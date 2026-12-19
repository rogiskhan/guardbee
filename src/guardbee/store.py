"""Store protocol, in-memory store and UTC window helpers."""
import hashlib
import logging
import threading
import time
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Protocol

from .digest import encode
from .errors import StoreError

MAX_AMOUNT = 2**53 - 1  # largest integer exact in Lua doubles; shared by all stores
_warned = False


class Store(Protocol):
    def get(self, key: str) -> int | None: ...

    def check_and_add(self, items: Sequence[tuple[str, int, int, int]]) -> bool:
        """items: (key, amount, max, ttl). All or nothing."""
        ...

    def consume_once(self, id: str, ttl: int) -> bool: ...


def _utc(now: int) -> datetime:
    return datetime.fromtimestamp(now, tz=timezone.utc)


def window_id(per: str, now: int) -> str:
    d = _utc(now)
    fmt = {"hour": "%Y-%m-%dT%H", "day": "%Y-%m-%d", "month": "%Y-%m"}.get(per)
    if fmt is None:
        raise ValueError(f"unknown window {per!r}")
    return d.strftime(fmt)


def window_ttl(per: str, now: int) -> int:
    d = _utc(now)
    if per == "hour":
        end = d.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    elif per == "day":
        end = d.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    elif per == "month":
        first = d.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        end = (first + timedelta(days=32)).replace(day=1)
    else:
        raise ValueError(f"unknown window {per!r}")
    return int((end - d).total_seconds()) + 3600


def budget_key(aud: str, sub: str, name: str, window: str) -> str:  # aud: apps sharing a store keep separate counters
    return "guardbee:budget:" + hashlib.sha256(encode(aud, sub, name, window)).hexdigest()


def once_key(id: str) -> str:
    return "guardbee:once:" + hashlib.sha256(encode(id)).hexdigest()


def _int(v, lo: int, what: str) -> int:
    if type(v) is not int or not lo <= v <= MAX_AMOUNT:
        raise StoreError(f"invalid {what}")
    return v


class MemoryStore:
    """Single-process store; entries are (value, expiry on time.monotonic())."""

    def __init__(self) -> None:
        global _warned
        self._lock = threading.Lock()
        self._data: dict[str, tuple[int, float]] = {}
        self._sweep_at = 1024
        if not _warned:
            _warned = True
            logging.getLogger("guardbee").warning(
                "guardbee MemoryStore is single-process only: budgets and "
                "one-time ids are not shared across processes or restarts")

    def _cur(self, key: str, now: float) -> int | None:  # call with lock held
        e = self._data.get(key)
        if e is None:
            return None
        if e[1] <= now:
            del self._data[key]
            return None
        return _int(e[0], 0, "stored value")

    def _sweep(self, now: float) -> None:  # call with lock held
        # one-time ids and old windows are never read again, so lazy purge alone would grow forever
        if len(self._data) >= self._sweep_at:
            self._data = {k: e for k, e in self._data.items() if e[1] > now}
            self._sweep_at = max(1024, 2 * len(self._data))  # amortised O(1) per write

    def get(self, key: str) -> int | None:
        with self._lock:
            return self._cur(key, time.monotonic())

    def check_and_add(self, items: Sequence[tuple[str, int, int, int]]) -> bool:
        now = time.monotonic()
        with self._lock:
            self._sweep(now)
            new: dict[str, tuple[int, float]] = {}
            for key, amount, mx, ttl in items:
                _int(amount, 0, "amount")
                _int(mx, 0, "max")
                _int(ttl, 1, "ttl")
                prev = new.get(key)
                cur = prev[0] if prev else (self._cur(key, now) or 0)
                total = cur + amount
                if total > mx:
                    return False
                new[key] = (total, prev[1] if prev else now + ttl)
            for key, (total, exp) in new.items():
                old = self._data.get(key)  # keep the existing expiry of a live counter
                self._data[key] = (total, old[1] if old and old[1] > now else exp)
            return True

    def consume_once(self, id: str, ttl: int) -> bool:
        _int(ttl, 1, "ttl")
        now = time.monotonic()
        with self._lock:
            self._sweep(now)
            if self._cur(id, now) is not None:
                return False
            self._data[id] = (1, now + ttl)
            return True
