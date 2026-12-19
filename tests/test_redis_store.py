import logging

import pytest

from guardbee.errors import StoreError
from test_store_contract import redis_client


@pytest.fixture
def rc():
    return redis_client()


@pytest.fixture
def rs(rc):
    from guardbee.redis_store import RedisStore
    return RedisStore(rc)


def test_corrupted_value_raises_store_error(rc, rs):
    for bad in ("abc", "-1", "007", "1.5", "99999999999999999999"):
        rc.set("k", bad)
        with pytest.raises(StoreError):
            rs.get("k")
        with pytest.raises(StoreError):
            rs.check_and_add([("j", 1, 10, 60), ("k", 1, 10, 60)])
        assert rs.get("j") is None  # nothing half-applied


def test_expiry_set(rc, rs):
    assert rs.check_and_add([("k", 1, 10, 60)])
    assert 0 < rc.ttl("k") <= 60


def test_unreachable_redis_raises_store_error():
    redis = pytest.importorskip("redis")
    from guardbee.redis_store import RedisStore
    s = RedisStore(redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=1, retry=None), check_eviction=False)
    for call in (lambda: s.get("a"), lambda: s.check_and_add([("a", 1, 2, 60)]),
                 lambda: s.consume_once("a", 60)):
        with pytest.raises(StoreError):
            call()


def test_unreachable_constructor_warns_not_raises(caplog):
    redis = pytest.importorskip("redis")
    from guardbee.redis_store import RedisStore
    with caplog.at_level(logging.WARNING, logger="guardbee"):
        RedisStore(redis.Redis(host="127.0.0.1", port=1, socket_connect_timeout=1, retry=None))
    assert any("could not check" in r.getMessage() for r in caplog.records)


def test_warns_on_eviction_policy(rc, caplog):
    from guardbee.redis_store import RedisStore
    old = rc.config_get("maxmemory-policy")["maxmemory-policy"]
    rc.config_set("maxmemory-policy", "allkeys-lru")
    try:
        with caplog.at_level(logging.WARNING, logger="guardbee"):
            RedisStore(rc)
    finally:
        rc.config_set("maxmemory-policy", old)
    assert any("allkeys-lru" in r.getMessage() for r in caplog.records)
