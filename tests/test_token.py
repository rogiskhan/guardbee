import base64
import hashlib
import hmac
import json

import pytest

from guardbee.errors import InvalidToken
from guardbee.keys import Keyring
from guardbee.token import Budget, Capability, mint, parse

KEY = b"k" * 32
KR = Keyring({"k1": KEY, "k0": b"o" * 32}, "k1")
NOW = 1_800_000_000
AUD, SID = "svc", "sess-1"


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign(payload_bytes, key=KEY):
    return b64(payload_bytes) + "." + b64(hmac.new(key, payload_bytes, hashlib.sha256).digest())


def base_payload(**over):
    p = dict(v=1, kid="k1", aud=AUD, jti="j" * 32, sub="u1", sid=SID, tools=["t"],
             resources={}, limits={}, budgets={}, acr="basic", auth_time=NOW,
             iat=NOW, exp=NOW + 900)
    p.update(over)
    return p


def forge(**over):
    p = {k: v for k, v in base_payload(**over).items() if v is not _DEL}
    return sign(json.dumps(p, sort_keys=True, separators=(",", ":")).encode())


_DEL = object()


def good():
    return mint(KR, audience=AUD, subject="u1", session_id=SID, tools=["t"], ttl=900, now=NOW)


def rej(token, reason, **kw):
    args = dict(audience=AUD, session_id=SID, now=NOW)
    args.update(kw)
    with pytest.raises(InvalidToken) as e:
        parse(token, KR, **args)
    assert e.value.reason == reason


def test_round_trip():
    t = mint(KR, audience=AUD, subject="u1", session_id=SID, tools=["a", "b"],
             resources={"line": ["l1", "l2"]}, limits={"a.amount": 5000},
             budgets={"a.amount": {"max": 10000, "per": "day"}}, ttl=900, now=NOW,
             acr="strong", auth_time=NOW - 10, act="a" * 64)
    c = parse(t, KR, audience=AUD, session_id=SID, now=NOW)
    assert isinstance(c, Capability)
    assert (c.v, c.kid, c.aud, c.sub, c.sid, c.acr) == (1, "k1", AUD, "u1", SID, "strong")
    assert c.tools == ("a", "b")
    assert c.resources == {"line": ("l1", "l2")}
    assert c.limits == {"a.amount": 5000}
    assert c.budgets == {"a.amount": Budget(10000, "day")}
    assert (c.auth_time, c.act, c.iat, c.exp) == (NOW - 10, "a" * 64, NOW, NOW + 900)
    assert len(c.jti) == 32


def test_defaults_and_unique_jti():
    c = parse(good(), KR, audience=AUD, session_id=SID, now=NOW)
    assert c.act is None and c.acr == "basic" and c.auth_time == NOW
    assert c.jti != parse(good(), KR, audience=AUD, session_id=SID, now=NOW).jti


def test_non_ascii_claims_round_trip():
    t = mint(KR, audience=AUD, subject="cliente-àèì-😀", session_id=SID, tools=["t"],
             resources={"line": ["línea-ñ"]}, ttl=900, now=NOW)
    c = parse(t, KR, audience=AUD, session_id=SID, now=NOW)
    assert c.sub == "cliente-àèì-😀" and c.resources["line"] == ("línea-ñ",)


def test_old_kid_still_verifies():
    t = mint(Keyring({"k0": b"o" * 32}, "k0"), audience=AUD, subject="u", session_id=SID,
             tools=[], ttl=60, now=NOW)
    assert parse(t, KR, audience=AUD, session_id=SID, now=NOW).kid == "k0"


@pytest.mark.parametrize("bad", [
    "nodot", "a.b.c", "", ".", "abc=.def", "ab+/.cd", "ab cd.ef", "é.é", "a" * 8193,
    "a.", ".a",
])
def test_bad_format(bad):
    rej(bad, "bad_format")


def test_bad_format_non_str_and_noncanonical_b64():
    rej(None, "bad_format")
    rej(b"a.b", "bad_format")
    t = good()
    p, m = t.split(".")
    # flip trailing bits of the MAC (length 43 -> last char has 2 spare bits)
    alt = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    i = alt.index(m[-1])
    rej(p + "." + m[:-1] + alt[i ^ 1], "bad_format")


def test_bad_format_payload_not_json_or_not_object():
    for raw in (b"\xff\xfe", b"not json", b"[1]", b'"x"', b"NaN", b"[" * 100000):
        rej(sign(raw), "bad_format")


def test_bad_signature():
    t = good()
    p, m = t.split(".")
    flip = lambda s: s[:5] + ("A" if s[5] != "A" else "B") + s[6:]
    tampered = b64(base64.urlsafe_b64decode(p + "==").replace(b'"u1"', b'"u2"'))
    rej(tampered + "." + m, "bad_signature")
    rej(p + "." + flip(m), "bad_signature")
    rej(p + "." + b64(b"\0" * 16), "bad_signature")


def test_wrong_key_is_bad_signature():
    rej(sign(json.dumps(base_payload()).encode(), key=b"z" * 32), "bad_signature")


def test_unknown_kid():
    rej(forge(kid="k9"), "unknown_kid")
    rej(forge(kid=_DEL), "unknown_kid")
    rej(forge(kid=5), "unknown_kid")


def test_duplicate_key():
    raw = json.dumps(base_payload(), sort_keys=True)[:-1] + ', "sub": "evil"}'
    rej(sign(raw.encode()), "duplicate_key")


def test_unknown_field():
    rej(forge(extra="x"), "unknown_field")


@pytest.mark.parametrize("over", [
    dict(exp="1800000900"), dict(exp=True), dict(exp=1.5e9), dict(iat=None),
    dict(limits={"a": -1}), dict(limits={"a": 1.5}), dict(limits={"a": True}),
    dict(tools=["t"] * 65), dict(tools="abc"), dict(tools=[1]), dict(tools=[""]),
    dict(sub=""), dict(sub="x" * 257), dict(sid=5), dict(aud=""), dict(jti=""),
    dict(sub="\ud800"),
    dict(acr="admin"), dict(act="A" * 64), dict(act="a" * 63), dict(act=5),
    dict(resources={f"t{i}": [] for i in range(17)}),
    dict(resources={"t": ["i"] * 257}), dict(resources={"t": "x"}), dict(resources=[]),
    dict(limits={f"l{i}": 1 for i in range(33)}),
    dict(budgets={f"b{i}": {"max": 1, "per": "day"} for i in range(33)}),
    dict(budgets={"b": {"max": 1, "per": "week"}}), dict(budgets={"b": {"max": -1, "per": "day"}}),
    dict(budgets={"b": {"max": 1}}), dict(budgets={"b": {"max": 1, "per": "day", "x": 1}}),
    dict(budgets={"b": 5}),
    dict(tools=_DEL), dict(budgets=_DEL),
])
def test_bad_type(over):
    rej(forge(**over), "bad_type")


def test_act_none_is_rejected_on_wire():
    # act is omitted when absent; an explicit null is not valid
    rej(forge(act=None), "bad_type")


def test_bad_version():
    rej(forge(v=2), "bad_version")
    rej(forge(v=True), "bad_version")


def test_wrong_audience_and_session():
    rej(good(), "wrong_audience", audience="other")
    rej(good(), "wrong_session", session_id="other")


def test_expired_boundary():
    rej(good(), "expired", now=NOW + 900)
    parse(good(), KR, audience=AUD, session_id=SID, now=NOW + 899)


def test_future_iat():
    rej(forge(iat=NOW + 31, auth_time=NOW, exp=NOW + 900), "future_iat")
    parse(forge(iat=NOW + 30, exp=NOW + 900), KR, audience=AUD, session_id=SID, now=NOW)


def test_bad_auth_time():
    rej(forge(auth_time=NOW + 31), "bad_auth_time")


def test_auth_time_in_future_vs_now():
    rej(forge(iat=NOW + 30, auth_time=NOW + 60, exp=NOW + 900), "bad_auth_time")


def test_ttl_too_long_and_nonpositive():
    rej(forge(exp=NOW + 3601), "ttl_too_long")
    rej(forge(exp=NOW), "ttl_too_long")
    rej(good(), "ttl_too_long", max_ttl=600)


def test_signature_checked_before_claims():
    # unsigned garbage claims must only ever reveal bad_signature
    p = json.dumps(base_payload(extra=1, v=9, exp="x")).encode()
    rej(b64(p) + "." + b64(b"\0" * 32), "bad_signature")


def test_oversize_valid_signature_rejected():
    rej(forge(tools=["x" * 200] * 64), "bad_format")


def test_mint_rejects_invalid_claims():
    ok = dict(audience=AUD, subject="u", session_id=SID, tools=["t"], now=NOW)
    for bad in (dict(ttl=0), dict(ttl=-5), dict(ttl=True), dict(ttl=3601),
                dict(ttl=60, limits={"a": 1.5}), dict(ttl=60, tools="abc"),
                dict(ttl=60, acr="x"), dict(ttl=60, act="zz"), dict(ttl=60, subject=""),
                dict(ttl=60, auth_time=NOW + 31),
                dict(ttl=60, budgets={"b": {"max": 1, "per": "week"}}),
                dict(ttl=60, resources={"t": ["x"] * 257}),
                dict(ttl=60, tools=["x" * 200] * 64)):
        with pytest.raises(ValueError):
            mint(KR, **{**ok, **bad})


def test_limit_and_budget_names_must_name_a_granted_tool():
    ok = dict(audience=AUD, subject="u", session_id=SID, tools=["refund"], now=NOW, ttl=60)
    for name in ("refunds.amount", "refund_amount", "refund.", "other.amount"):  # typos would drop the limit
        for claims in (dict(limits={name: 1}), dict(budgets={name: {"max": 1, "per": "day"}})):
            with pytest.raises(ValueError, match="bad_limit_name"):
                mint(KR, **ok, **claims)
    rej(forge(limits={"x.a": 1}), "bad_limit_name")
    rej(forge(budgets={"x.a": {"max": 1, "per": "day"}}), "bad_limit_name")


def test_amounts_bounded_by_store_cap():
    from guardbee.store import MAX_AMOUNT
    ok = dict(audience=AUD, subject="u", session_id=SID, tools=["t"], now=NOW, ttl=60)
    for bad in (dict(limits={"t.a": MAX_AMOUNT + 1}), dict(budgets={"t.a": {"max": MAX_AMOUNT + 1, "per": "day"}})):
        with pytest.raises(ValueError):
            mint(KR, **ok, **bad)
    mint(KR, **ok, limits={"t.a": MAX_AMOUNT}, budgets={"t.a": {"max": MAX_AMOUNT, "per": "day"}})
    rej(forge(limits={"a": 2**60}), "bad_type")
    rej(forge(budgets={"b": {"max": 2**60, "per": "day"}}), "bad_type")
