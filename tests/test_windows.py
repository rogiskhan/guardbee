from datetime import datetime, timezone

import pytest

from guardbee.store import budget_key, once_key, window_id, window_ttl


def ts(*a):
    return int(datetime(*a, tzinfo=timezone.utc).timestamp())


def test_window_ids():
    n = ts(2026, 12, 18, 14, 5)
    assert window_id("hour", n) == "2026-12-18T14"
    assert window_id("day", n) == "2026-12-18"
    assert window_id("month", n) == "2026-12"


def test_day_window_rolls_at_utc_midnight():
    assert window_id("day", ts(2026, 12, 18, 23, 59, 59)) == "2026-12-18"
    assert window_id("day", ts(2026, 12, 19, 0, 0, 1)) == "2026-12-19"


def test_month_window_december_to_january():
    assert window_id("month", ts(2026, 12, 31, 23, 59, 59)) == "2026-12"
    assert window_id("month", ts(2027, 1, 1, 0, 0, 1)) == "2027-01"
    assert window_ttl("month", ts(2026, 12, 31, 23, 0, 0)) == 3600 + 3600


def test_window_ttl_positive_and_past_window_end():
    n = ts(2026, 12, 18, 14, 0, 0)
    assert window_ttl("hour", n) == 3600 + 3600
    assert window_ttl("day", n) == 10 * 3600 + 3600
    assert window_ttl("month", n) > 13 * 86400


def test_bad_per():
    with pytest.raises(ValueError):
        window_id("week", 0)
    with pytest.raises(ValueError):
        window_ttl("week", 0)


def test_keys_do_not_collide():
    w = "2026-12-18"
    assert budget_key("app", "a:b", "c", w) != budget_key("app", "a", "b:c", w)
    assert budget_key("billing", "a", "b", w) != budget_key("support", "a", "b", w)
    assert budget_key("app", "a", "b", w).startswith("guardbee:budget:")
    assert once_key("x").startswith("guardbee:once:")
