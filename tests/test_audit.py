import json
import logging

import pytest

import guardbee as gb

KEY = b"k" * 32
T0 = 1_766_000_000
KEYS = {"time", "event", "outcome", "reason", "jti", "sub", "tool", "arg_names"}


@gb.guard(bind={"customer_id": "subject"}, confirm_if={"amount_cents": {"gt": 2000}})
def refund(customer_id: str, amount_cents: int):
    return "ok"


@gb.guard()
def swap(msisdn: str):
    raise RuntimeError("backend down")


@pytest.fixture
def env(monkeypatch):
    def setup(**kw):
        gb.configure(keyring=gb.Keyring({"k1": KEY}, signing_kid="k1"), store=gb.MemoryStore(), **kw)
    setup()
    monkeypatch.setattr("guardbee.gate._now", lambda: T0)
    return setup


def token():
    return gb.issue(subject="cust-123", session_id="s-1", tools=["refund", "swap"], ttl=900)


def lines(caplog):
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == "guardbee.audit"]


def test_every_outcome_logs_one_json_line(env, caplog):
    caplog.set_level(logging.INFO, logger="guardbee.audit")
    tok = token()
    cases = [
        (lambda: refund(amount_cents=100), None, "allow", "ok"),
        (lambda: refund(customer_id="x", amount_cents=1), gb.Blocked, "block", "binding_mismatch"),
        (lambda: refund(amount_cents=3000), gb.ConfirmationRequired, "confirm", "confirm_required"),
    ]
    with gb.capability(tok, session_id="s-1"):
        for call, exc, outcome, reason in cases:
            caplog.clear()
            if exc:
                with pytest.raises(exc):
                    call()
            else:
                call()
            (line,) = lines(caplog)
            assert set(line) == KEYS
            assert (line["outcome"], line["reason"], line["tool"], line["sub"]) == (outcome, reason, "refund", "cust-123")
            assert line["arg_names"] == ["amount_cents", "customer_id"]
    caplog.clear()
    with pytest.raises(gb.Blocked):
        refund(amount_cents=100)
    (line,) = lines(caplog)
    assert (line["reason"], line["jti"], line["sub"]) == ("no_capability", None, None)
    caplog.clear()
    with gb.capability(tok, session_id="s-1"), pytest.raises(RuntimeError):
        swap(msisdn="+39")
    assert [(x["event"], x["outcome"]) for x in lines(caplog)] == [("decision", "allow"), ("tool_error", "error")]


def test_args_not_logged_by_default(env, caplog):
    caplog.set_level(logging.INFO, logger="guardbee.audit")
    with gb.capability(token(), session_id="s-1"):
        refund(amount_cents=1234)
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "1234" not in text and "args" not in lines(caplog)[0]


def test_audit_args_hook(env, caplog):
    caplog.set_level(logging.INFO, logger="guardbee.audit")
    env(audit_args=lambda tool, args: {"amount_cents": args["amount_cents"]})
    with gb.capability(token(), session_id="s-1"):
        refund(amount_cents=1234)
    assert lines(caplog)[0]["args"] == {"amount_cents": 1234}


def test_invalid_token_logged(env, caplog):
    caplog.set_level(logging.INFO, logger="guardbee.audit")
    tok = token()
    with gb.capability(tok + "x", session_id="s-1"):
        with pytest.raises(gb.Blocked) as e:
            refund(amount_cents=1)
    assert e.value.reason == "invalid_token"
    first, second = lines(caplog)
    assert (first["event"], first["outcome"], first["reason"]) == ("verify", "block", "bad_signature")
    assert second["reason"] == "invalid_token"
    assert tok not in caplog.text


@gb.guard(bind={"customer_id": "subject"}, confirm_if={"amount_cents": {"gt": 2000}})
def refund_idem(customer_id: str, amount_cents: int, idempotency_key: str = ""):
    return (customer_id, amount_cents, idempotency_key)


def test_mutating_hook_cannot_change_args(env):
    def hook(tool, args):
        args["customer_id"] = "***"
        args.pop("idempotency_key", None)
        return {}

    env(audit_args=hook)
    tok = gb.issue(subject="cust-123", session_id="s-1", tools=["refund_idem"], ttl=900)
    with gb.capability(tok, session_id="s-1"):
        cust, amount, idem = refund_idem(amount_cents=100)
        with pytest.raises(gb.ConfirmationRequired) as e:
            refund_idem(amount_cents=3000)
    assert (cust, amount, len(idem)) == ("cust-123", 100, 64)
    assert e.value.call_args == {"customer_id": "cust-123", "amount_cents": 3000}
