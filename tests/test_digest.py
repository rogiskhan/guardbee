import pytest

from guardbee.digest import (
    action_digest, canonical_args, check_arg_types, confirm_id, encode, idempotency_key,
)

K = b"k" * 32


def test_encode_length_prefixed():
    assert encode("ab", "c") == b"\x00\x00\x00\x02ab\x00\x00\x00\x01c"
    assert encode("a", "bc") != encode("ab", "c")


def test_encode_bytes_used_as_is_and_str_is_utf8():
    assert encode(b"\xff", "à") == b"\x00\x00\x00\x01\xff\x00\x00\x00\x02\xc3\xa0"


def test_float_rejected():
    with pytest.raises(ValueError):
        check_arg_types({"amount_cents": 20.0})


def test_nested_value_rejected():
    with pytest.raises(ValueError):
        check_arg_types({"a": [1]})


def test_bool_none_int_str_allowed():
    check_arg_types({"a": True, "b": None, "c": 3, "d": "x"})


def test_canonical_args_sorted_compact_ascii():
    assert canonical_args({"b": "à", "a": 1}) == '{"a":1,"b":"\\u00e0"}'


def test_digest_independent_of_key_order():
    assert action_digest(K, "t", {"a": 1, "b": "x"}) == action_digest(K, "t", {"b": "x", "a": 1})


def test_digest_changes_with_tool_and_args():
    base = action_digest(K, "t", {"a": 1})
    assert base != action_digest(K, "u", {"a": 1})
    assert base != action_digest(K, "t", {"a": 2})
    assert base != action_digest(b"j" * 32, "t", {"a": 1})


def test_digest_non_ascii_stable():
    a = {"sub": "cliente-àèì-😀"}
    assert action_digest(K, "t", a) == action_digest(K, "t", dict(a))


def test_domain_separation():
    assert confirm_id(K, "j", "x") != idempotency_key(K, "j", "x")
    assert len(confirm_id(K, "j", "x")) == 64


def test_str_subclass_and_intenum_rejected():
    import enum

    class S(str):
        pass

    class E(enum.IntEnum):
        A = 1

    for bad in (S("x"), E.A):
        with pytest.raises(ValueError):
            check_arg_types({"a": bad})


def test_action_digest_known_answer():
    import hashlib
    import hmac
    import struct
    key, tool, args = b"\x01" * 32, "refund", {"customer_id": "c-1", "amount_cents": 500}
    canon = b'{"amount_cents":500,"customer_id":"c-1"}'
    fields = [b"guardbee-act-v1", tool.encode(), canon]
    exp = hmac.new(key, b"".join(struct.pack(">I", len(f)) + f for f in fields), hashlib.sha256).hexdigest()
    assert action_digest(key, tool, args) == exp
