import logging
import os
import threading

import pytest

from guardbee import store as store_mod
from guardbee.errors import StoreError
from guardbee.store import MemoryStore



def redis_client():
    """Client for GUARDBEE_TEST_REDIS_URL with its db flushed; skips if unset, fails if set but unusable."""
    url = os.environ.get("GUARDBEE_TEST_REDIS_URL")
    if not url:
        pytest.skip("GUARDBEE_TEST_REDIS_URL not set")
    import redis  # set but not installed is a failure, not a skip
    c = redis.Redis.from_url(url, socket_connect_timeout=1)
    try:
        c.flushdb()  # only the selected db
    except redis.RedisError as e:
        pytest.fail(f"GUARDBEE_TEST_REDIS_URL is set but redis is unreachable: {type(e).__name__}")
    return c


def _redis_store():
    from guardbee.redis_store import RedisStore
    return RedisStore(redis_client())


FACTORIES = {"memory": MemoryStore, "redis": _redis_store}


@pytest.fixture(params=list(FACTORIES))
def store(request):
    return FACTORIES[request.param]()


def test_check_and_add_all_or_nothing(store):
    assert store.check_and_add([("a", 5, 10, 60)])
    assert not store.check_and_add([("a", 1, 10, 60), ("b", 11, 10, 60)])
    assert store.get("a") == 5
    assert store.get("b") is None


def test_check_and_add_exact_max_allowed(store):
    assert store.check_and_add([("a", 10, 10, 60)])
    assert store.get("a") == 10
    assert not store.check_and_add([("a", 1, 10, 60)])
    assert store.get("a") == 10


def test_duplicate_keys_in_one_call_are_summed(store):
    assert not store.check_and_add([("a", 6, 10, 60), ("a", 6, 10, 60)])
    assert store.get("a") is None


def test_consume_once(store):
    assert store.consume_once("x", 60) is True
    assert store.consume_once("x", 60) is False
    assert store.consume_once("y", 60) is True


def test_threads_never_exceed_max(store):
    ok = []

    def go():
        ok.append(store.check_and_add([("a", 2000, 10000, 60)]))

    ts = [threading.Thread(target=go) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(ok) == 5 and store.get("a") == 10000


def test_threads_consume_once_single_winner(store):
    ok = []
    ts = [threading.Thread(target=lambda: ok.append(store.consume_once("z", 60))) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(ok) == 1


@pytest.mark.parametrize("item", [
    ("a", -1, 10, 60), ("a", True, 10, 60), ("a", 1.0, 10, 60), ("a", "1", 10, 60),
    ("a", 1, -1, 60), ("a", 1, True, 60), ("a", 1, 2**63, 60), ("a", 1, 2**53, 60),
    ("a", 1, 10, 0), ("a", 1, 10, -5), ("a", 1, 10, True), ("a", 1, 10, 1.5),
])
def test_invalid_inputs_raise(store, item):
    with pytest.raises(StoreError):
        store.check_and_add([item])
    assert store.get("a") is None


def test_invalid_consume_ttl(store):
    for ttl in (0, -1, True, 1.5):
        with pytest.raises(StoreError):
            store.consume_once("x", ttl)


def test_corrupt_stored_value_raises():
    s = MemoryStore()
    s.check_and_add([("a", 1, 10, 60)])
    s._data["a"] = (-1, s._data["a"][1])
    with pytest.raises(StoreError):
        s.check_and_add([("a", 1, 10, 60)])
    with pytest.raises(StoreError):
        s.get("a")
    s._data["a"] = (True, s._data["a"][1])
    with pytest.raises(StoreError):
        s.get("a")


def test_ttl_expiry(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(store_mod.time, "monotonic", lambda: t[0])
    s = MemoryStore()
    assert s.consume_once("x", 10)
    s.check_and_add([("a", 7, 10, 10)])
    t[0] += 9
    assert not s.consume_once("x", 10) and s.get("a") == 7
    t[0] += 1
    assert s.get("a") is None
    assert s.consume_once("x", 10)
    assert s.check_and_add([("a", 10, 10, 10)])


def test_memory_store_sweeps_expired_entries(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(store_mod.time, "monotonic", lambda: t[0])
    s = MemoryStore()
    for i in range(5000):
        assert s.consume_once(f"old{i}", 1)
    t[0] += 2  # every old id has expired and none is ever read again
    for i in range(5000):
        assert s.consume_once(f"new{i}", 100)
    assert len(s._data) == 5000
    assert not s.consume_once("new0", 100) and s.consume_once("old0", 1)


def test_memory_store_warns_once(caplog, monkeypatch):
    monkeypatch.setattr(store_mod, "_warned", False)
    with caplog.at_level(logging.WARNING, logger="guardbee"):
        MemoryStore()
        MemoryStore()
    msgs = [r for r in caplog.records if "single-process only" in r.getMessage()]
    assert len(msgs) == 1
