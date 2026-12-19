import pytest

from guardbee.errors import (
    Blocked, ConfirmationRequired, GuardbeeError, InvalidToken, StepUpRequired, StoreError,
)


def test_safe_messages_have_no_reason():
    assert "binding" not in Blocked("binding_mismatch").safe_message
    assert Blocked("x").safe_message == "This action isn't allowed for your account."


def test_step_up_attributes_and_no_leak():
    e = StepUpRequired("refund", {"customer_id": "SECRET-1"}, "act1", "ch1", "cap")
    assert (e.tool, e.call_args, e.action, e.challenge_id, e.capability) == (
        "refund", {"customer_id": "SECRET-1"}, "act1", "ch1", "cap")
    assert e.reason == "step_up_required"
    assert e.safe_message == "This action needs extra verification."
    assert "SECRET-1" not in str(e)


def test_confirmation_required():
    e = ConfirmationRequired("refund", {"n": "SECRET-2"}, "cid")
    assert (e.tool, e.call_args, e.confirm_id) == ("refund", {"n": "SECRET-2"}, "cid")
    assert e.reason == "confirm_required"
    assert e.safe_message == "Please confirm this action."
    assert "SECRET-2" not in str(e)


@pytest.mark.parametrize("cls", [Blocked, InvalidToken, StoreError])
def test_simple_errors(cls):
    e = cls("why")
    assert isinstance(e, GuardbeeError) and e.reason == "why" and str(e) == "why"
    assert "why" not in e.safe_message
