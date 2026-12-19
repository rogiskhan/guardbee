import pytest

from guardbee.keys import MIN_KEY_BYTES, Keyring

K = b"k" * 32


def test_signing_and_get():
    kr = Keyring({"k1": K, "k0": b"o" * 32}, "k1")
    assert kr.signing() == ("k1", K)
    assert kr.get("k0") == b"o" * 32
    assert kr.get("nope") is None


def test_keyring_short_key():
    assert MIN_KEY_BYTES == 32
    with pytest.raises(ValueError):
        Keyring({"k1": b"x" * 31}, "k1")


def test_keyring_bad_signing_kid_or_empty():
    with pytest.raises(ValueError):
        Keyring({"k1": K}, "k2")
    with pytest.raises(ValueError):
        Keyring({}, "k1")


def test_keyring_rejects_non_bytes():
    with pytest.raises(ValueError):
        Keyring({"k1": "k" * 32}, "k1")


def test_from_env_missing_returns_none():
    assert Keyring.from_env({}) is None


def test_from_env_reads_utf8():
    kr = Keyring.from_env({"GUARDBEE_SECRET": "s" * 32})
    assert kr.signing() == ("k1", b"s" * 32)


def test_from_env_short_or_empty_raises():
    for v in ("short", ""):
        with pytest.raises(ValueError):
            Keyring.from_env({"GUARDBEE_SECRET": v})
