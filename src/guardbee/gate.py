"""Public API around decide(): config, request context, store, audit, exceptions."""
import contextvars
import dataclasses
import functools
import hmac
import inspect
import json
import secrets
import time
from collections.abc import Mapping
from contextlib import contextmanager
from types import SimpleNamespace

from . import audit
from .decision import IDEM, decide
from .digest import _mac, action_digest
from .errors import Blocked, ConfirmationRequired, GuardbeeError, InvalidToken, StepUpRequired, StoreError
from .keys import Keyring
from .rules import Rule
from .store import MemoryStore, budget_key, once_key, window_id, window_ttl
from .token import Capability, mint, parse

_cfg = None
_ctx = contextvars.ContextVar("guardbee_capability", default=(None, None, ()))  # (cap, bad reason, confirmed)
_SKIP = ("self", "cls")  # allowed only as the first param, which is then left out of the gate
_OUTCOME = {StepUpRequired: "step_up", ConfirmationRequired: "confirm"}


def _now() -> int:
    return int(time.time())


def configure(*, keyring=None, audience="app", store=None, skew=30, max_ttl=3600, step_up_ttl=120,
              audit_args=None) -> None:
    global _cfg
    no_key = "no signing key: set GUARDBEE_SECRET or configure(keyring=...)"
    if keyring is None:
        try:
            keyring = Keyring.from_env()
        except ValueError:  # short GUARDBEE_SECRET: no key, every call blocks
            keyring, no_key = None, "GUARDBEE_SECRET is shorter than 32 bytes"
    _cfg = SimpleNamespace(keyring=keyring, audience=audience, skew=skew, max_ttl=max_ttl, no_key=no_key,
                           store=MemoryStore() if store is None else store, step_up_ttl=step_up_ttl)
    audit.hook = audit_args


def _conf():
    if _cfg is None:
        configure()
    return _cfg


def issue(*, subject, session_id, tools, resources=None, limits=None, budgets=None, ttl,
          acr="basic", auth_time=None) -> str:
    c = _conf()
    if c.keyring is None:
        raise ValueError(c.no_key)
    return mint(c.keyring, audience=c.audience, subject=subject, session_id=session_id, tools=tools,
                resources=resources, limits=limits, budgets=budgets, ttl=ttl, now=_now(), acr=acr,
                auth_time=auth_time, max_ttl=c.max_ttl)


def verify(token: str, *, session_id: str):
    c = _conf()
    try:
        if c.keyring is None:
            raise InvalidToken("no_key")
        return parse(token, c.keyring, audience=c.audience, session_id=session_id, now=_now(),
                     skew=c.skew, max_ttl=c.max_ttl)
    except InvalidToken as e:
        audit.emit("verify", outcome="block", reason=e.reason, cap=None, tool=None)
        raise


@contextmanager
def capability(token: str, *, session_id: str, confirmed=()):
    """Never raises on a bad token: guarded calls inside block with invalid_token instead."""
    cap = bad = None
    if _conf().keyring is not None:  # no key: guarded calls block no_key, nothing is parsed
        try:
            cap = verify(token, session_id=session_id)
        except InvalidToken:
            bad = "invalid_token"
    reset = _ctx.set((cap, bad, tuple(confirmed)))
    try:
        yield
    finally:
        _ctx.reset(reset)


def _plain(o):
    return dict(o) if isinstance(o, Mapping) else dataclasses.asdict(o)


def _challenge_mac(key, nonce, tool, action, cap) -> str:
    claims = json.dumps({f.name: getattr(cap, f.name) for f in dataclasses.fields(cap)},
                        sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=_plain)
    return _mac(key, "guardbee-challenge-v1", nonce, tool, action, claims)


def _run(event, cap, tool, args, body):
    """Run body(), turn any failure into a model-safe exception, emit exactly one audit line."""
    out = exc = None
    try:
        out = body()
    except StoreError:
        exc = Blocked("store_error")
    except GuardbeeError as e:
        exc = e
    except Exception:
        exc = Blocked("internal_error")
    seen = out if isinstance(out, dict) else getattr(exc, "call_args", args)
    seen = seen if isinstance(seen, Mapping) else None
    audit.emit(event, outcome="allow" if exc is None else _OUTCOME.get(type(exc), "block"),
               reason="ok" if exc is None else exc.reason, cap=cap, tool=tool,
               arg_names=seen or (), args=seen)
    if exc is not None:
        raise exc
    return out


def _check(cap, rule, args, confirmed, store, bad=None) -> dict:
    c = _conf()
    store = c.store if store is None else store

    def body():
        if c.keyring is None:
            raise Blocked("no_key")
        if bad:
            raise Blocked(bad)
        if cap is None:
            raise Blocked("no_capability")
        key = c.keyring.get(cap.kid)
        if key is None:
            raise Blocked("no_key")
        t = _now()
        mine = [(n, b, budget_key(cap.aud, cap.sub, n, window_id(b.per, t)))
                for n, b in cap.budgets.items() if n.startswith(rule.name + ".")]
        d = decide(cap, rule, args, {n: store.get(k) for n, _, k in mine}, t, frozenset(confirmed), key)
        if d.outcome == "step_up":
            nonce = secrets.token_hex(16)
            mac = _challenge_mac(c.keyring.signing()[1], nonce, rule.name, d.action, cap)
            raise StepUpRequired(rule.name, dict(d.args), d.action, nonce + "." + mac, cap)
        if d.outcome == "confirm":
            raise ConfirmationRequired(rule.name, dict(d.args), d.confirm_id)
        if d.outcome != "allow":
            raise Blocked(d.reason)
        for i in d.consume:
            if not store.consume_once(once_key(i), cap.exp - t + c.skew):
                raise Blocked("already_used")
        charges = [(k, d.charges[n], b.max, window_ttl(b.per, t)) for n, b, k in mine if n in d.charges]
        if charges and not store.check_and_add(charges):
            raise Blocked("budget_exceeded")
        return dict(d.args)

    return _run("decision", cap, getattr(rule, "name", None), args, body)


def check(cap, rule, args, *, confirmed=(), store=None) -> dict:
    """Backend entry point: the same decision as @guard on a verified capability."""
    return _check(cap, rule, args, confirmed, store)


def issue_step_up(challenge) -> str:
    """Challenges are server-side state: pass the StepUpRequired the gate raised; never rebuild one from client data."""
    c = _conf()
    cap = getattr(challenge, "capability", None)

    def body():
        if c.keyring is None:
            raise Blocked("no_key")
        if not isinstance(challenge, StepUpRequired) or not isinstance(cap, Capability):
            raise Blocked("bad_challenge")
        cap_key = c.keyring.get(cap.kid)
        if cap_key is None:  # kid revoked since the challenge
            raise Blocked("invalid_token")
        try:
            nonce, mac = challenge.challenge_id.split(".")
            ok = hmac.compare_digest(mac, _challenge_mac(c.keyring.signing()[1], nonce, challenge.tool,
                                                         challenge.action, cap))
            # the MAC covers action, not call_args: tie them together under the key decide() used
            args = {k: v for k, v in challenge.call_args.items() if k != IDEM}
            ok = hmac.compare_digest(action_digest(cap_key, challenge.tool, args), challenge.action) and ok
        except Exception:  # malformed id, claims or call_args
            ok = False
        if not ok:
            raise Blocked("bad_challenge")
        now = _now()
        ttl = min(c.step_up_ttl, cap.exp - now)  # never outlives the session capability
        if ttl <= 0:
            raise Blocked("invalid_token")
        # single use for as long as the session capability could still be stepped up
        if not c.store.consume_once(once_key("challenge:" + challenge.challenge_id), cap.exp - now + c.skew):
            raise Blocked("challenge_used")
        kid, key = c.keyring.signing()  # the re-run's decide() digests with the step-up token's key
        return mint(c.keyring, audience=c.audience, subject=cap.sub, session_id=cap.sid, tools=cap.tools,
                    resources=cap.resources, limits=cap.limits,
                    budgets={k: dataclasses.asdict(b) for k, b in cap.budgets.items()},
                    ttl=ttl, now=now, acr="strong", auth_time=now, act=action_digest(key, challenge.tool, args), max_ttl=c.max_ttl)

    return _run("step_up_issue", cap, getattr(challenge, "tool", None), getattr(challenge, "call_args", None), body)


def guard(*, bind=None, step_up=False, max_auth_age=300, confirm_if=None):
    def deco(fn):
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        for p in params:
            if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD, p.POSITIONAL_ONLY):
                raise TypeError(f"guarded tool {fn.__name__!r}: no *args, **kwargs or positional-only params")
        if any(p.name in _SKIP for p in params[1:]):
            raise TypeError(f"guarded tool {fn.__name__!r}: self/cls only as the first param")
        owner = fn.__qualname__.rpartition(".")[0]
        in_class = bool(owner) and not owner.endswith("<locals>")  # a free function's self/cls is gated
        skip = params[0].name if in_class and params and params[0].name in _SKIP else None
        rule = Rule(fn.__name__, tuple(n for n in sig.parameters if n != skip),
                    {} if bind is None else bind, step_up, max_auth_age, confirm_if)
        rule.validate()

        def gate(a, kw):
            cap, bad, confirmed = _ctx.get()
            try:
                given = sig.bind_partial(*a, **kw).arguments
                # bound params get their value from the capability, never from a default
                args = {**{p.name: p.default for p in params if p.default is not p.empty
                           and p.name not in rule.bind}, **given}
            except TypeError:  # unknown or duplicate argument: decide() blocks bad_arg_type
                args = None
            extra = {skip: args.pop(skip)} if skip and args and skip in args else {}
            return {**extra, **_check(cap, rule, args, confirmed, None, bad)}

        def tool_error(call):
            audit.emit("tool_error", outcome="error", reason="tool_exception", cap=_ctx.get()[0],
                       tool=rule.name, arg_names=[n for n in call if n != skip])

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def wrapper(*a, **kw):
                call = gate(a, kw)
                try:
                    return await fn(**call)
                except Exception:
                    tool_error(call)
                    raise
        else:
            @functools.wraps(fn)
            def wrapper(*a, **kw):
                call = gate(a, kw)
                try:
                    return fn(**call)
                except Exception:
                    tool_error(call)
                    raise
        wrapper.rule = rule
        return wrapper
    return deco
