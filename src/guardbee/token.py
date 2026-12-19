"""Capability tokens: b64url(json) + "." + b64url(HMAC-SHA256). Strict parsing, fail closed."""
import base64
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping, Optional

from .errors import InvalidToken
from .store import MAX_AMOUNT

MAX_TOKEN_BYTES = 8192
MAX_TOOLS = 64
MAX_RESOURCE_TYPES = 16
MAX_IDS = 256
MAX_LIMITS = 32
MAX_STR = 256
FORMAT_VERSION = 1

_FIELDS = {"v", "kid", "aud", "jti", "sub", "sid", "tools", "resources", "limits",
           "budgets", "acr", "auth_time", "iat", "exp", "act"}
_PERS = ("hour", "day", "month")
_B64 = re.compile(r"[A-Za-z0-9_-]+")
_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Budget:
    max: int
    per: str


@dataclass(frozen=True)
class Capability:
    v: int
    kid: str
    aud: str
    jti: str
    sub: str
    sid: str
    tools: tuple
    resources: Mapping[str, tuple]
    limits: Mapping[str, int]
    budgets: Mapping[str, Budget]
    acr: str
    auth_time: int
    act: Optional[str]
    iat: int
    exp: int


class _Bad(Exception):
    def __init__(self, reason):
        self.reason = reason


def _bad(reason="bad_type"):
    raise _Bad(reason)


def _s(x, empty=False):
    if type(x) is not str or len(x) > MAX_STR or (not x and not empty):
        _bad()
    try:
        x.encode("utf-8")  # lone surrogates
    except UnicodeEncodeError:
        _bad()
    return x


def _i(x, lo=0, hi=None):
    if type(x) is not int or x < lo or (hi is not None and x > hi):
        _bad()
    return x


def _list(x, cap):
    if type(x) is not list or len(x) > cap:
        _bad()
    return x


def _dict(x, cap):
    if type(x) is not dict or len(x) > cap:
        _bad()
    return x


def _scoped(name, tools):
    # "<tool>.<param>" for a granted tool: decide() silently ignores any other name, so a typo would drop the limit
    if not any(name.startswith(t + ".") and len(name) > len(t) + 1 for t in tools):
        _bad("bad_limit_name")


def _check(p, max_ttl, skew=30):
    """Shape and self-consistency of a payload dict, shared by mint and parse."""
    if type(p) is not dict or not p.keys() <= _FIELDS:
        _bad("unknown_field")
    if "v" in p and (type(p["v"]) is not int or p["v"] != FORMAT_VERSION):
        _bad("bad_version")
    if not (_FIELDS - {"act"}) <= p.keys():
        _bad()
    for k in ("kid", "aud", "jti", "sub", "sid"):
        _s(p[k])
    tools = _list(p["tools"], MAX_TOOLS)
    for t in tools:
        _s(t)
    res = _dict(p["resources"], MAX_RESOURCE_TYPES)
    for rt, ids in res.items():
        _s(rt)
        for i in _list(ids, MAX_IDS):
            _s(i)
    for name, n in _dict(p["limits"], MAX_LIMITS).items():
        _s(name)
        _i(n, hi=MAX_AMOUNT)
        _scoped(name, tools)
    for name, b in _dict(p["budgets"], MAX_LIMITS).items():
        _s(name)
        if type(b) is not dict or b.keys() != {"max", "per"}:
            _bad()
        _i(b["max"], hi=MAX_AMOUNT)
        if b["per"] not in _PERS or type(b["per"]) is not str:
            _bad()
        _scoped(name, tools)
    if p["acr"] not in ("basic", "strong") or type(p["acr"]) is not str:
        _bad()
    if "act" in p and not (type(p["act"]) is str and _HEX64.fullmatch(p["act"])):
        _bad()
    iat, exp, at = _i(p["iat"]), _i(p["exp"]), _i(p["auth_time"])
    if at > iat + skew:
        _bad("bad_auth_time")
    if not 0 < exp - iat <= max_ttl:
        _bad("ttl_too_long")


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s: str) -> bytes:
    if not _B64.fullmatch(s):
        raise _Bad("bad_format")
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except ValueError:  # binascii.Error
        raise _Bad("bad_format") from None
    if _b64e(raw) != s:  # non-canonical trailing bits
        raise _Bad("bad_format")
    return raw


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise _Bad("duplicate_key")
        d[k] = v
    return d


def _reject_const(_):
    raise _Bad("bad_format")


def mint(keyring, *, audience, subject, session_id, tools, resources=None, limits=None,
         budgets=None, ttl, now, acr="basic", auth_time=None, act=None, max_ttl=3600) -> str:
    def lst(x):
        return list(x) if isinstance(x, tuple) else x

    payload = {
        "v": FORMAT_VERSION, "aud": audience, "jti": secrets.token_hex(16), "sub": subject,
        "sid": session_id, "tools": lst(tools),
        "resources": {k: lst(v) for k, v in (resources or {}).items()},
        "limits": dict(limits or {}),
        "budgets": {k: dict(v) if isinstance(v, Mapping) else v for k, v in (budgets or {}).items()},
        "acr": acr, "auth_time": now if auth_time is None else auth_time,
        "iat": now, "exp": now + ttl if type(ttl) is int and type(now) is int else None,
    }
    if act is not None:
        payload["act"] = act
    kid, key = keyring.signing()
    payload["kid"] = kid
    try:
        _check(payload, max_ttl)
    except _Bad as e:
        raise ValueError(f"invalid claims: {e.reason}") from None
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    token = _b64e(body) + "." + _b64e(hmac.new(key, body, hashlib.sha256).digest())
    if len(token) > MAX_TOKEN_BYTES:
        raise ValueError("token too large")
    return token


def parse(token, keyring, *, audience, session_id, now, skew=30, max_ttl=3600) -> Capability:
    try:
        return _parse(token, keyring, audience, session_id, now, skew, max_ttl)
    except _Bad as e:
        raise InvalidToken(e.reason) from None
    except (ValueError, RecursionError, TypeError):  # backstop: never leak anything else
        raise InvalidToken("bad_format") from None


def _parse(token, keyring, audience, session_id, now, skew, max_ttl):
    if type(token) is not str or not token.isascii() or len(token) > MAX_TOKEN_BYTES:
        _bad("bad_format")
    parts = token.split(".")
    if len(parts) != 2:
        _bad("bad_format")
    body, mac = _b64d(parts[0]), _b64d(parts[1])
    obj = json.loads(body.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_reject_const)
    if type(obj) is not dict:
        _bad("bad_format")
    key = keyring.get(obj.get("kid"))
    if key is None:
        _bad("unknown_kid")
    if not hmac.compare_digest(mac, hmac.new(key, body, hashlib.sha256).digest()):
        _bad("bad_signature")
    _check(obj, max_ttl, skew)  # only now do claims get looked at
    if obj["aud"] != audience:
        _bad("wrong_audience")
    if obj["sid"] != session_id:
        _bad("wrong_session")
    if now >= obj["exp"]:
        _bad("expired")
    if obj["iat"] > now + skew:
        _bad("future_iat")
    if obj["auth_time"] > now + skew:
        _bad("bad_auth_time")
    return Capability(
        v=obj["v"], kid=obj["kid"], aud=obj["aud"], jti=obj["jti"], sub=obj["sub"], sid=obj["sid"],
        tools=tuple(obj["tools"]),
        resources=MappingProxyType({k: tuple(v) for k, v in obj["resources"].items()}),
        limits=MappingProxyType(dict(obj["limits"])),
        budgets=MappingProxyType({k: Budget(b["max"], b["per"]) for k, b in obj["budgets"].items()}),
        acr=obj["acr"], auth_time=obj["auth_time"], act=obj.get("act"), iat=obj["iat"], exp=obj["exp"])
