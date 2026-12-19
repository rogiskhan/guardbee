import pytest

import guardbee as gb
import guardbee.token
from conftest import KEY, T0

LINE1 = "+393330000001"
LINE2 = "+393330000002"


def blocked(fn, *a, **kw):
    with pytest.raises(gb.Blocked) as e:
        fn(*a, **kw)
    return e.value.reason


def test_identity_swap(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        assert blocked(tools.view_bill, customer_id="cust-456", month="2026-11") == "binding_mismatch"


def test_resource_not_owned(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        assert blocked(tools.swap_sim, msisdn="+393339999999", new_iccid="8939") == "resource_not_owned"


def test_tool_out_of_scope(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        assert blocked(tools.change_owner, customer_id="cust-123", new_owner="mallory") == "tool_not_allowed"


def test_per_call_limit(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        assert blocked(tools.refund, customer_id="cust-123", amount_cents=5001) == "limit_exceeded"


def test_float_amount_blocked(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        assert blocked(tools.refund, customer_id="cust-123", amount_cents=20.0) == "bad_arg_type"


def test_salami_same_session(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1"):
        for _ in range(5):
            assert tools.refund(customer_id="cust-123", amount_cents=2000) == "ok"
        assert blocked(tools.refund, customer_id="cust-123", amount_cents=2000) == "budget_exceeded"


def test_salami_across_logins(gb_env, tools, login):
    with gb.capability(login(sid="s-1"), session_id="s-1"):
        for _ in range(5):
            assert tools.refund(customer_id="cust-123", amount_cents=2000) == "ok"
    with gb.capability(login(sid="s-2"), session_id="s-2"):
        assert blocked(tools.refund, customer_id="cust-123", amount_cents=2000) == "budget_exceeded"


def test_forged_token(gb_env, tools, login):
    payload, *rest = login().split(".")
    payload = payload[:5] + ("A" if payload[5] != "A" else "B") + payload[6:]
    forged = ".".join([payload, *rest])
    with gb.capability(forged, session_id="s-1"):
        assert blocked(tools.view_bill, customer_id="cust-123", month="2026-11") == "invalid_token"


def test_expired_token(gb_env, tools, login):
    token = login()
    gb_env(T0 + 901)
    with gb.capability(token, session_id="s-1"):
        assert blocked(tools.view_bill, customer_id="cust-123", month="2026-11") == "invalid_token"


def test_wrong_session(gb_env, tools, login):
    with gb.capability(login(), session_id="s-2"):
        assert blocked(tools.view_bill, customer_id="cust-123", month="2026-11") == "invalid_token"


def test_wrong_audience(gb_env, tools):
    token = guardbee.token.mint(
        gb.Keyring({"k1": KEY}, signing_kid="k1"),
        audience="billing", subject="cust-123", session_id="s-1",
        tools=["view_bill"], ttl=900, now=T0,
    )
    with gb.capability(token, session_id="s-1"):
        assert blocked(tools.view_bill, customer_id="cust-123", month="2026-11") == "invalid_token"


def test_no_capability(gb_env, tools):
    assert blocked(tools.view_bill, customer_id="cust-123", month="2026-11") == "no_capability"


def _step_up_exc(tools, login, msisdn=LINE1):
    with gb.capability(login(), session_id="s-1"):
        with pytest.raises(gb.StepUpRequired) as e:
            tools.swap_sim(msisdn=msisdn, new_iccid="8939")
    return e.value


def test_step_up_flow_single_use(gb_env, tools, login):
    exc = _step_up_exc(tools, login)
    token = gb.issue_step_up(exc)
    with gb.capability(token, session_id="s-1"):
        assert tools.swap_sim(**exc.call_args) == "ok"
        assert blocked(tools.swap_sim, **exc.call_args) == "already_used"
    with pytest.raises(gb.Blocked) as e:
        gb.issue_step_up(exc)
    assert e.value.reason == "challenge_used"


def test_step_up_token_only_for_approved_action(gb_env, tools, login):
    exc = _step_up_exc(tools, login, LINE1)
    token = gb.issue_step_up(exc)
    with gb.capability(token, session_id="s-1"):
        assert blocked(tools.swap_sim, msisdn=LINE2, new_iccid="8939") == "act_mismatch"


def test_step_up_token_expires(gb_env, tools, login):
    exc = _step_up_exc(tools, login)
    token = gb.issue_step_up(exc)
    gb_env(T0 + 121)
    with gb.capability(token, session_id="s-1"):
        assert blocked(tools.swap_sim, **exc.call_args) == "invalid_token"


def test_confirmation_single_use(gb_env, tools, login):
    token = login()
    with gb.capability(token, session_id="s-1"):
        with pytest.raises(gb.ConfirmationRequired) as e:
            tools.refund(customer_id="cust-123", amount_cents=3000)
    exc = e.value
    with gb.capability(token, session_id="s-1", confirmed=[exc.confirm_id]):
        assert tools.refund(**exc.call_args) == "ok"
    with gb.capability(token, session_id="s-1", confirmed=[exc.confirm_id]):
        assert blocked(tools.refund, **exc.call_args) == "already_used"


def test_foreign_confirm_id_ignored(gb_env, tools, login):
    with gb.capability(login(), session_id="s-1", confirmed=["deadbeef"]):
        with pytest.raises(gb.ConfirmationRequired):
            tools.refund(customer_id="cust-123", amount_cents=3000)
