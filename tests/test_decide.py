import pytest

from guardbee.decision import Decision, decide
from guardbee.digest import action_digest, confirm_id, idempotency_key
from guardbee.rules import Rule
from guardbee.token import Budget, Capability

K = b"k" * 32
NOW = 1_000_000


def cap(**kw):
    d = dict(v=1, kid="k1", aud="svc", jti="jti-1", sub="cust-1", sid="s1", tools=("refund",),
             resources={"order": ("o-1", "o-2")}, limits={"refund.amount_cents": 5000},
             budgets={"refund.amount_cents": Budget(10000, "day")}, acr="basic",
             auth_time=NOW - 10, act=None, iat=NOW - 10, exp=NOW + 900)
    d.update(kw)
    return Capability(**d)


def rule(**kw):
    d = dict(name="refund", params=("customer_id", "order_id", "amount_cents", "idempotency_key"),
             bind={"customer_id": "subject", "order_id": "resources.order"})
    d.update(kw)
    return Rule(**d)


def run(c=None, r=None, args=None, usage=None, confirmed=frozenset(), key=K, now=NOW):
    c = cap() if c is None else c
    a = {"customer_id": "cust-1", "order_id": "o-1", "amount_cents": 500} if args is None else args
    return decide(c, r or rule(), a, {'refund.amount_cents': None} if usage is None else usage, now, confirmed, key)


def act_of(args, r=None):
    return action_digest(K, "refund", args)


BASE = {"customer_id": "cust-1", "order_id": "o-1", "amount_cents": 500}

CASES = [
    ("bad_rule_name", dict(r=rule(name="")), "block", "bad_rule"),
    ("bad_rule_notrule", dict(r="x"), "block", "bad_rule"),
    ("bad_rule_limit_arg", dict(c=cap(limits={"refund.nope": 1})), "block", "bad_rule"),
    ("bad_rule_budget_arg", dict(c=cap(budgets={"refund.nope": Budget(1, "day")})), "block", "bad_rule"),
    ("other_tool_limit_ignored", dict(c=cap(limits={"other.nope": 1})), "allow", "ok"),
    ("no_capability", dict(c=False), "block", "no_capability"),
    ("expired", dict(now=NOW + 900), "block", "invalid_token"),
    ("tool_not_allowed", dict(c=cap(tools=("other",))), "block", "tool_not_allowed"),
    ("extra_key", dict(args={**BASE, "evil": 1}), "block", "bad_arg_type"),
    ("missing_key", dict(args={"customer_id": "cust-1", "order_id": "o-1"}), "block", "bad_arg_type"),
    ("float", dict(args={**BASE, "amount_cents": 5.0}), "block", "bad_arg_type"),
    ("bool_amount", dict(args={**BASE, "amount_cents": True}), "block", "bad_arg_type"),
    ("negative_amount", dict(args={**BASE, "amount_cents": -1}), "block", "bad_arg_type"),
    ("none_amount", dict(args={**BASE, "amount_cents": None}), "block", "bad_arg_type"),
    ("args_not_mapping", dict(args=[1]), "block", "bad_arg_type"),
    ("bound_nonstr", dict(args={**BASE, "order_id": 5}), "block", "bad_arg_type"),
    ("subject_mismatch", dict(args={**BASE, "customer_id": "cust-2"}), "block", "binding_mismatch"),
    ("resource_not_owned", dict(args={**BASE, "order_id": "o-9"}), "block", "resource_not_owned"),
    ("resource_type_unknown", dict(c=cap(resources={})), "block", "resource_not_owned"),
    ("resource_ambiguous", dict(args={"customer_id": "cust-1", "amount_cents": 5}), "block", "resource_ambiguous"),
    ("resource_empty_list", dict(c=cap(resources={"order": ()}), args={"amount_cents": 5}), "block", "resource_ambiguous"),
    ("limit_exceeded", dict(args={**BASE, "amount_cents": 5001}), "block", "limit_exceeded"),
    ("limit_equal_ok", dict(args={**BASE, "amount_cents": 5000}), "allow", "ok"),
    ("budget_exceeded", dict(usage={"refund.amount_cents": 9600}), "block", "budget_exceeded"),
    ("budget_exact_ok", dict(usage={"refund.amount_cents": 9500}), "allow", "ok"),
    ("usage_none_is_zero", dict(usage={"refund.amount_cents": None}), "allow", "ok"),
    ("bad_usage_str", dict(usage={"refund.amount_cents": "1"}), "block", "bad_usage"),
    ("bad_usage_bool", dict(usage={"refund.amount_cents": True}), "block", "bad_usage"),
    ("bad_usage_neg", dict(usage={"refund.amount_cents": -1}), "block", "bad_usage"),
    ("bad_usage_float", dict(usage={"refund.amount_cents": 1.0}), "block", "bad_usage"),
    ("act_mismatch", dict(c=cap(act="0" * 64)), "block", "act_mismatch"),
    ("step_up_required_basic", dict(r=rule(step_up=True)), "step_up", "step_up_required"),
    ("step_up_no_act", dict(c=cap(acr="strong"), r=rule(step_up=True)), "step_up", "step_up_required"),
    ("confirm_required", dict(r=rule(confirm_if={"amount_cents": {"gt": 100}})), "confirm", "confirm_required"),
    ("confirm_not_triggered", dict(r=rule(confirm_if={"amount_cents": {"gt": 1000}})), "allow", "ok"),
    ("bad_key_type", dict(key="str"), "block", "internal_error"),
    ("empty_key", dict(key=b""), "block", "internal_error"),
    ("bad_now", dict(now=1.5), "block", "internal_error"),
    ("confirmed_garbage", dict(r=rule(confirm_if={"amount_cents": {"gt": 100}}), confirmed=5), "block", "internal_error"),
]


@pytest.mark.parametrize("name,kw,outcome,reason", CASES, ids=[c[0] for c in CASES])
def test_table(name, kw, outcome, reason):
    if kw.get("c") is False:
        kw = {**kw, "c": None}
        d = decide(None, rule(), BASE, {}, NOW, frozenset(), K)
    else:
        d = run(**kw)
    assert (d.outcome, d.reason) == (outcome, reason)
    if outcome == "block":
        assert d.args == {} and d.charges == {} and d.consume == ()


def test_missing_usage_key_blocks():
    for u in ({}, {"unrelated": 1}):
        d = run(usage=u)
        assert (d.outcome, d.reason) == ("block", "bad_usage")


def test_pure_no_io():
    assert run().outcome == "allow"


def test_absent_subject_bind_filled():
    d = run(args={"order_id": "o-1", "amount_cents": 5})
    assert d.outcome == "allow" and d.args["customer_id"] == "cust-1"


def test_absent_resource_bind_filled_only_if_single():
    c = cap(resources={"order": ("o-1",)})
    d = run(c=c, args={"customer_id": "cust-1", "amount_cents": 5})
    assert d.outcome == "allow" and d.args["order_id"] == "o-1"
    assert run(args={"customer_id": "cust-1", "amount_cents": 5}).reason == "resource_ambiguous"


def test_bool_amount_rejected():
    d = run(args={**BASE, "amount_cents": True})
    assert (d.outcome, d.reason) == ("block", "bad_arg_type")


def test_idempotency_key_overwritten_and_stable():
    a = run(args={**BASE, "idempotency_key": "attacker"})
    b = run()
    assert a.args["idempotency_key"] == b.args["idempotency_key"] != "attacker"
    assert a.args["idempotency_key"] == idempotency_key(K, "jti-1", a.action)
    assert a.action == action_digest(K, "refund", BASE)


def test_charges_reported_on_allow():
    d = run()
    assert d.charges == {"refund.amount_cents": 500} and d.consume == ()


def test_step_up_age_boundary():
    args = {**BASE, "idempotency_key": None}
    del args["idempotency_key"]
    act = action_digest(K, "refund", BASE)
    r = rule(step_up=True)
    ok = run(c=cap(acr="strong", act=act, auth_time=NOW - 300), r=r)
    assert (ok.outcome, ok.consume) == ("allow", ("jti:jti-1",))
    late = run(c=cap(acr="strong", act=act, auth_time=NOW - 301), r=r)
    assert (late.outcome, late.reason) == ("step_up", "step_up_required")
    ahead = run(c=cap(acr="strong", act=act, auth_time=NOW + 1), r=r)  # issuing server's clock 1 s ahead
    assert ahead.outcome == "allow"


def test_act_for_other_call_blocks_even_without_step_up():
    other = action_digest(K, "refund", {**BASE, "amount_cents": 1})
    assert run(c=cap(act=other)).reason == "act_mismatch"


def test_confirm_flow():
    r = rule(confirm_if={"amount_cents": {"gt": 100}})
    first = run(r=r)
    assert first.outcome == "confirm" and first.confirm_id == confirm_id(K, "jti-1", first.action)
    again = run(r=r, confirmed=frozenset({first.confirm_id}))
    assert again.outcome == "allow" and again.consume == ("confirm:" + first.confirm_id,)
    wrong = run(r=r, confirmed=frozenset({"x"}))
    assert wrong.outcome == "confirm"


def test_confirm_id_depends_on_action():
    r = rule(confirm_if={"amount_cents": {"gt": 100}})
    first = run(r=r)
    other = run(r=r, args={**BASE, "amount_cents": 501}, confirmed=frozenset({first.confirm_id}))
    assert other.outcome == "confirm"


def test_str_subclass_arg_rejected():
    class S(str):
        pass
    d = run(args={**BASE, "customer_id": S("cust-1")})
    assert (d.outcome, d.reason) == ("block", "bad_arg_type")


def test_decision_frozen():
    with pytest.raises(Exception):
        run().outcome = "block"
    assert isinstance(run(), Decision)


@pytest.mark.parametrize("over,args", [
    (dict(tools="refund_and_more"), BASE),  # str: membership would be a substring test
    (dict(tools=["refund"]), BASE),
    (dict(resources={"order": "o-1-o-2"}), {**BASE, "order_id": "o"}),
    (dict(resources={"order": ["o-1"]}), BASE),
    (dict(resources=[("order", ("o-1",))]), BASE),
    (dict(limits=[("refund.amount_cents", 5000)]), BASE),
    (dict(budgets="refund.amount_cents"), BASE),
])
def test_malformed_hand_built_capability_blocks(over, args):
    d = run(c=cap(**over), args=args)
    assert (d.outcome, d.reason) == ("block", "invalid_token")
