import dataclasses

import pytest

from guardbee.rules import Rule, confirm_matches

P = ("customer_id", "amount", "reason")


def R(**kw):
    return Rule(name="refund", params=kw.pop("params", P), **kw)


def test_valid_rule():
    R(bind={"customer_id": "subject"}, confirm_if={"amount": {"gt": 2000}}).validate()


def test_validate_rejects_bind_to_unknown_param():
    with pytest.raises(ValueError):
        R(bind={"nope": "subject"}).validate()


@pytest.mark.parametrize("t", ["customer", "resources.", "resources", "Subject", ""])
def test_validate_rejects_bad_bind_target(t):
    with pytest.raises(ValueError):
        R(bind={"customer_id": t}).validate()


def test_bind_resources_ok():
    R(bind={"customer_id": "resources.customer"}).validate()


def test_validate_rejects_unknown_operator():
    with pytest.raises(ValueError):
        R(confirm_if={"amount": {"lt": 5}}).validate()


def test_validate_rejects_unknown_confirm_arg_and_in_non_list():
    with pytest.raises(ValueError):
        R(confirm_if={"zzz": {"gt": 1}}).validate()
    with pytest.raises(ValueError):
        R(confirm_if={"reason": {"in": "abc"}}).validate()


@pytest.mark.parametrize("v", [0, -1, True, 1.5, "300", None])
def test_validate_rejects_bad_max_auth_age(v):
    with pytest.raises(ValueError):
        R(max_auth_age=v).validate()


@pytest.mark.parametrize("kw", [
    {"bind": ["customer_id"]}, {"bind": {"customer_id": 1}}, {"bind": {1: "subject"}},
    {"confirm_if": {"amount": 5}}, {"confirm_if": ["amount"]}, {"confirm_if": {"amount": {}}},
    {"step_up": 1}, {"step_up": "yes"}, {"params": ["amount"]}, {"params": ("a", 1)},
    {"params": ("a", "a")}, {"params": "amount"},
])
def test_validate_only_raises_value_error_on_wrong_types(kw):
    with pytest.raises(ValueError):
        R(**kw).validate()


def test_bad_name():
    with pytest.raises(ValueError):
        Rule(name="", params=P).validate()
    with pytest.raises(ValueError):
        Rule(name=5, params=P).validate()


def test_frozen_and_readonly():
    r = R(bind={"customer_id": "subject"}, confirm_if={"amount": {"gt": 1}})
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.step_up = True
    with pytest.raises(TypeError):
        r.bind["x"] = "subject"
    with pytest.raises(TypeError):
        r.confirm_if["amount"]["gt"] = 99


def test_defaults():
    r = R()
    assert r.bind == {} and r.step_up is False and r.max_auth_age == 300 and r.confirm_if is None


def test_confirm_gt():
    r = R(confirm_if={"amount": {"gt": 2000}})
    assert confirm_matches(r, {"amount": 2000}) is False
    assert confirm_matches(r, {"amount": 2001}) is True


def test_confirm_gte_eq():
    assert confirm_matches(R(confirm_if={"amount": {"gte": 5}}), {"amount": 5}) is True
    assert confirm_matches(R(confirm_if={"reason": {"eq": "x"}}), {"reason": "y"}) is False
    assert confirm_matches(R(confirm_if={"reason": {"eq": "x"}}), {"reason": "x"}) is True


def test_confirm_none_is_false():
    assert confirm_matches(R(), {"amount": 10**9}) is False


def test_confirm_and_semantics():
    r = R(confirm_if={"amount": {"gt": 100, "gte": 500}})
    assert confirm_matches(r, {"amount": 300}) is False
    assert confirm_matches(r, {"amount": 500}) is True
    r2 = R(confirm_if={"amount": {"gt": 100}, "reason": {"eq": "fraud"}})
    assert confirm_matches(r2, {"amount": 200, "reason": "ok"}) is False
    assert confirm_matches(r2, {"amount": 200, "reason": "fraud"}) is True


def test_confirm_in():
    r = R(confirm_if={"reason": {"in": ["fraud", "chargeback"]}})
    assert confirm_matches(r, {"reason": "fraud"}) is True
    assert confirm_matches(r, {"reason": "other"}) is False


def test_confirm_type_mismatch_requires_confirmation():
    r = R(confirm_if={"amount": {"gt": 2000}})
    assert confirm_matches(r, {"amount": "abc"}) is True
    assert confirm_matches(r, {"amount": True}) is True
    assert confirm_matches(r, {"amount": None}) is True
    assert confirm_matches(r, {}) is True


def test_mismatch_beats_false_condition_regardless_of_order():
    r = R(confirm_if={"reason": {"eq": "x"}, "amount": {"gt": 5}})
    assert confirm_matches(r, {"reason": "y", "amount": "abc"}) is True


def test_in_list_is_frozen_after_construction():
    src = ["fraud"]
    r = R(confirm_if={"reason": {"in": src}})
    r.validate()
    src[0] = "zzz"
    src.append("other")
    assert confirm_matches(r, {"reason": "fraud"}) is True
    assert isinstance(r.confirm_if["reason"]["in"], tuple)
    with pytest.raises(TypeError):
        r.confirm_if["reason"]["in"][0] = "zzz"
    with pytest.raises(TypeError):
        r.confirm_if["reason"]["x"] = 1


@pytest.mark.parametrize("c", [{"eq": {"a": 1}}, {"in": [[1]]}, {"gt": 1.5}, {"eq": [1]}])
def test_validate_rejects_non_scalar_operands(c):
    with pytest.raises(ValueError):
        R(confirm_if={"amount": c}).validate()
