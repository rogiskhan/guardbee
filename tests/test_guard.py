import asyncio
import threading

import pytest

import guardbee as gb
from guardbee.errors import StoreError

KEY = b"k" * 32
T0 = 1_766_000_000


@pytest.fixture
def env(monkeypatch):
    gb.configure(keyring=gb.Keyring({"k1": KEY}, signing_kid="k1"), store=gb.MemoryStore())
    monkeypatch.setattr("guardbee.gate._now", lambda: T0)


def token(sid="s-1", **kw):
    p = dict(subject="cust-123", session_id=sid, tools=["view_bill", "refund", "avatar", "aview_bill"],
             resources={"msisdn": ["+39333"]}, ttl=900)
    p.update(kw)
    if "refund" in p["tools"]:  # limit names must name a granted tool
        p.setdefault("limits", {"refund.amount_cents": 5000})
        p.setdefault("budgets", {"refund.amount_cents": {"max": 10000, "per": "day"}})
    return gb.issue(**p)


@gb.guard(bind={"customer_id": "subject"})
def view_bill(customer_id: str, month: str):
    return (customer_id, month)


@gb.guard(bind={"customer_id": "subject"})
async def aview_bill(customer_id: str, month: str):
    return (customer_id, month)


@gb.guard(bind={"customer_id": "subject"})
def refund(customer_id: str, amount_cents: int, idempotency_key: str = ""):
    return "ok"


@gb.guard(bind={"customer_id": "subject"})
async def arefund(customer_id: str, amount_cents: int):
    await asyncio.sleep(0)
    return "ok"


def reason(fn, *a, **kw):
    with pytest.raises(gb.Blocked) as e:
        fn(*a, **kw)
    return e.value.reason


def test_sync_and_async_tools_guarded(env):
    assert reason(view_bill, month="2026-11") == "no_capability"
    with pytest.raises(gb.Blocked):
        asyncio.run(aview_bill(month="2026-11"))
    with gb.capability(token(), session_id="s-1"):
        assert view_bill(month="2026-11") == ("cust-123", "2026-11")
        assert asyncio.run(aview_bill(month="2026-11")) == ("cust-123", "2026-11")
    assert view_bill.rule.name == "view_bill" and view_bill.__wrapped__.__name__ == "view_bill"


def test_decoration_rejects_kwargs():
    with pytest.raises(TypeError):
        gb.guard()(lambda *a: None)
    with pytest.raises(TypeError):
        gb.guard()(lambda **kw: None)


def test_decoration_rejects_bad_rule():
    with pytest.raises(ValueError):
        @gb.guard(bind={"nope": "subject"})
        def t(a: str): ...
    with pytest.raises(ValueError):
        @gb.guard(confirm_if={"a": {"lt": 1}})
        def u(a: int): ...


def test_tool_receives_exact_decided_args(env):
    seen = {}

    @gb.guard(bind={"customer_id": "subject"})
    def refund(customer_id: str, amount_cents: int, idempotency_key: str = ""):
        seen.update(customer_id=customer_id, amount_cents=amount_cents, idem=idempotency_key)

    with gb.capability(token(), session_id="s-1"):
        refund(amount_cents=100, idempotency_key="model-chosen")
    assert seen["customer_id"] == "cust-123" and seen["amount_cents"] == 100
    assert len(seen["idem"]) == 64 and seen["idem"] != "model-chosen"


def test_positional_args_bind_like_keywords(env):
    seen = []

    @gb.guard(bind={"customer_id": "subject"}, confirm_if={"amount_cents": {"gt": 10}})
    def refund(customer_id: str, amount_cents: int):
        ...

    with gb.capability(token(), session_id="s-1"):
        with pytest.raises(gb.ConfirmationRequired) as a:
            refund("cust-123", 500)
        with pytest.raises(gb.ConfirmationRequired) as b:
            refund(customer_id="cust-123", amount_cents=500)
        assert reason(refund, "cust-123", 500, customer_id="x") == "bad_arg_type"  # duplicate
        assert reason(refund, "cust-123", 500, extra=1) == "bad_arg_type"  # unknown
    assert a.value.confirm_id == b.value.confirm_id
    assert a.value.call_args == b.value.call_args == {"customer_id": "cust-123", "amount_cents": 500}


def test_method_tool_ignores_self(env):
    class Tools:
        @gb.guard(bind={"customer_id": "subject"})
        def view_bill(self, customer_id: str, month: str):
            return (self, customer_id, month)

    t = Tools()
    assert Tools.view_bill.rule.params == ("customer_id", "month")
    with gb.capability(token(), session_id="s-1"):
        assert t.view_bill(month="2026-11") == (t, "cust-123", "2026-11")
        assert t.view_bill("cust-123", "2026-11") == (t, "cust-123", "2026-11")


def test_thread_without_context_is_blocked(env):
    out = []
    with gb.capability(token(), session_id="s-1"):
        th = threading.Thread(target=lambda: out.append(reason(view_bill, month="2026-11")))
        th.start()
        th.join()
    assert out == ["no_capability"]


def test_budgets_are_per_audience(env):
    store = gb.MemoryStore()
    for aud in ("billing", "support"):  # two apps, one shared store, the same customer
        gb.configure(keyring=gb.Keyring({"k1": KEY}, signing_kid="k1"), audience=aud, store=store)
        with gb.capability(token(budgets={"refund.amount_cents": {"max": 3000, "per": "day"}}), session_id="s-1"):
            assert refund(amount_cents=3000) == "ok"
            assert reason(refund, amount_cents=1) == "budget_exceeded"


def test_concurrent_async_refunds_respect_budget(env):
    async def main():
        async def one():
            try:
                return await arefund(amount_cents=2000)
            except gb.Blocked as e:
                return e.reason
        return await asyncio.gather(*(one() for _ in range(10)))

    with gb.capability(token(tools=["arefund"], limits={},
                             budgets={"arefund.amount_cents": {"max": 10000, "per": "day"}}),
                       session_id="s-1"):
        res = asyncio.run(main())
    assert res.count("ok") == 5 and res.count("budget_exceeded") == 5


class BadStore:
    def get(self, key):
        raise StoreError("down")

    check_and_add = consume_once = get


def test_store_error_blocks(env):
    gb.configure(keyring=gb.Keyring({"k1": KEY}, signing_kid="k1"), store=BadStore())
    with gb.capability(token(), session_id="s-1"):
        assert reason(refund, amount_cents=100) == "store_error"

    class Boom(BadStore):
        def get(self, key):
            raise RuntimeError("x")

    gb.configure(keyring=gb.Keyring({"k1": KEY}, signing_kid="k1"), store=Boom())
    with gb.capability(token(), session_id="s-1"):
        assert reason(refund, amount_cents=100) == "internal_error"


def test_missing_key_blocks(env, monkeypatch):
    tok = token()
    monkeypatch.delenv("GUARDBEE_SECRET", raising=False)
    gb.configure()
    with gb.capability(tok, session_id="s-1"):
        assert reason(view_bill, month="2026-11") == "no_key"
    assert reason(view_bill, month="2026-11") == "no_key"
    with pytest.raises(ValueError):
        token()


def test_backend_check_matches_guard(env):
    tok = token()
    cap = gb.verify(tok, session_id="s-1")
    assert gb.check(cap, view_bill.rule, {"month": "2026-11"}) == {"customer_id": "cust-123", "month": "2026-11"}
    with pytest.raises(gb.Blocked) as e:
        gb.check(cap, view_bill.rule, {"customer_id": "cust-456", "month": "2026-11"})
    assert e.value.reason == "binding_mismatch"
    with gb.capability(tok, session_id="s-1"):
        assert reason(view_bill, customer_id="cust-456", month="2026-11") == "binding_mismatch"
    with pytest.raises(gb.InvalidToken):
        gb.verify(tok, session_id="s-2")


def test_safe_message_returned(env):
    with gb.capability(token(), session_id="s-1"):
        with pytest.raises(gb.Blocked) as e:
            view_bill(customer_id="cust-456", month="2026-11")
    msg = e.value.safe_message
    assert msg == "This action isn't allowed for your account."
    assert "cust" not in msg and "binding" not in msg


def test_self_cls_only_as_first_param():
    with pytest.raises(TypeError):
        @gb.guard()
        def f(a: str, self: str): ...
    with pytest.raises(TypeError):
        @gb.guard()
        def g(a: str, cls: str): ...

    with pytest.raises(TypeError):
        class T:
            @gb.guard()
            def m(self, a: str, cls: str = ""): ...


@gb.guard(bind={"msisdn": "resources.msisdn"}, step_up=True)
def swap(msisdn: str, iccid: str):
    return "ok"


def _challenge():
    with gb.capability(token(tools=["swap"]), session_id="s-1"):
        with pytest.raises(gb.StepUpRequired) as e:
            swap(iccid="8939")
    return e.value


def test_tampered_challenge_blocked(env):
    import dataclasses
    from types import MappingProxyType, SimpleNamespace

    exc = _challenge()
    cap = exc.capability
    S = gb.StepUpRequired
    bad = [
        S(exc.tool, exc.call_args, exc.action, exc.challenge_id, dataclasses.replace(cap, sub="cust-456")),
        S(exc.tool, exc.call_args, exc.action, exc.challenge_id,
          dataclasses.replace(cap, resources=MappingProxyType({"msisdn": ("+39999",)}))),
        S(exc.tool, exc.call_args, "0" * 64, exc.challenge_id, cap),
        S("other", exc.call_args, exc.action, exc.challenge_id, cap),
        SimpleNamespace(tool=exc.tool, call_args=exc.call_args, action=exc.action,
                        challenge_id=exc.challenge_id, capability=cap),
        S(exc.tool, exc.call_args, exc.action, "deadbeef." + "0" * 64, cap),
        S(exc.tool, exc.call_args, exc.action, "nodot", cap),
        S(exc.tool, exc.call_args, exc.action, None, cap),
        S(exc.tool, exc.call_args, exc.action, exc.challenge_id, "not a cap"),
    ]
    for b in bad:
        assert reason(gb.issue_step_up, b) == "bad_challenge"
    tok = gb.issue_step_up(exc)  # tampered attempts did not burn the real challenge
    with gb.capability(tok, session_id="s-1"):
        assert swap(**exc.call_args) == "ok"


def test_step_up_revoked_kid_blocked(env):
    exc = _challenge()
    gb.configure(keyring=gb.Keyring({"k2": b"z" * 32}, signing_kid="k2"), store=gb.MemoryStore())
    with pytest.raises(gb.Blocked):
        gb.issue_step_up(exc)


def test_step_up_survives_key_rotation(env):
    tok = token(tools=["swap"])  # session issued under k1
    gb.configure(keyring=gb.Keyring({"k1": KEY, "k2": b"n" * 32}, signing_kid="k2"), store=gb.MemoryStore())
    with gb.capability(tok, session_id="s-1"):
        with pytest.raises(gb.StepUpRequired) as e:
            swap(iccid="8939")
    exc = e.value
    with gb.capability(gb.issue_step_up(exc), session_id="s-1"):
        assert swap(**exc.call_args) == "ok"


def test_step_up_challenge_with_altered_call_args_blocked(env):
    exc = _challenge()
    for args in ({**exc.call_args, "iccid": "evil"}, {**exc.call_args, "msisdn": "+39999"}, None, {"x": object()}):
        bad = gb.StepUpRequired(exc.tool, args, exc.action, exc.challenge_id, exc.capability)
        assert reason(gb.issue_step_up, bad) == "bad_challenge"
    with gb.capability(gb.issue_step_up(exc), session_id="s-1"):  # not burned
        assert swap(**exc.call_args) == "ok"


def test_step_up_rebuilt_from_server_side_state(env):
    import json
    tok = token(tools=["swap"])
    with gb.capability(tok, session_id="s-1"):
        with pytest.raises(gb.StepUpRequired) as e:
            swap(iccid="8939")
    x = e.value
    # what a multi-worker app keeps server-side across the OTP round-trip
    saved = json.dumps({"tool": x.tool, "call_args": x.call_args, "action": x.action,
                        "challenge_id": x.challenge_id, "token": tok})
    s = json.loads(saved)
    rebuilt = gb.StepUpRequired(s["tool"], s["call_args"], s["action"], s["challenge_id"],
                                gb.verify(s["token"], session_id="s-1"))
    with gb.capability(gb.issue_step_up(rebuilt), session_id="s-1"):
        assert swap(**s["call_args"]) == "ok"


def test_check_has_no_now_parameter():
    import inspect
    assert "now" not in inspect.signature(gb.check).parameters


def test_short_secret_has_its_own_error(monkeypatch):
    monkeypatch.setenv("GUARDBEE_SECRET", "changeme")
    gb.configure()
    with pytest.raises(ValueError) as e:
        gb.issue(subject="c", session_id="s", tools=["view_bill"], ttl=60)
    assert "shorter than 32 bytes" in str(e.value) and "changeme" not in str(e.value)
    assert reason(view_bill, month="2026-11") == "no_key"
    monkeypatch.delenv("GUARDBEE_SECRET")
    gb.configure()
    with pytest.raises(ValueError, match="set GUARDBEE_SECRET"):
        gb.issue(subject="c", session_id="s", tools=["view_bill"], ttl=60)


def test_bound_param_with_default_is_filled_by_binding(env):
    @gb.guard(bind={"customer_id": "subject"})
    def view_bill(month: str, customer_id: str = None):
        return (customer_id, month)

    with gb.capability(token(), session_id="s-1"):
        assert view_bill("2026-11") == ("cust-123", "2026-11")
        assert reason(view_bill, "2026-11", customer_id="cust-456") == "binding_mismatch"


def test_self_named_param_of_free_function_is_gated(env):
    @gb.guard()
    def free(self: str, x: str):
        return (self, x)

    class Tools:
        @gb.guard()
        def free(self, x: str):
            return x

    assert free.rule.params == ("self", "x")
    assert Tools.free.rule.params == ("x",)
    with gb.capability(token(tools=["free"]), session_id="s-1"):
        assert reason(free, self=object(), x="a") == "bad_arg_type"
        assert free("a", "b") == ("a", "b")
        assert Tools().free(x="b") == "b"


def test_backend_check_with_store_confirm_and_budget(env):
    rule = gb.Rule("refund", ("customer_id", "amount_cents", "idempotency_key"), {"customer_id": "subject"},
                   confirm_if={"amount_cents": {"gt": 1000}})
    cap = gb.verify(token(), session_id="s-1")
    backend = gb.MemoryStore()
    with pytest.raises(gb.ConfirmationRequired) as e:
        gb.check(cap, rule, {"amount_cents": 4000}, store=backend)
    out = gb.check(cap, rule, {"amount_cents": 4000}, confirmed=[e.value.confirm_id], store=backend)
    assert out["customer_id"] == "cust-123" and len(out["idempotency_key"]) == 64
    with pytest.raises(gb.Blocked) as r:  # confirmation is single use in that store
        gb.check(cap, rule, {"amount_cents": 4000}, confirmed=[e.value.confirm_id], store=backend)
    assert r.value.reason == "already_used"
    for _ in range(6):  # 4000 + 6 * 1000 = the 10000/day budget, charged in the backend store
        gb.check(cap, rule, {"amount_cents": 1000}, store=backend)
    with pytest.raises(gb.Blocked) as r:
        gb.check(cap, rule, {"amount_cents": 1}, store=backend)
    assert r.value.reason == "budget_exceeded"
    with gb.capability(token(), session_id="s-1"):  # the configured store was never charged
        assert refund(amount_cents=5000) == "ok" and refund(amount_cents=5000) == "ok"
