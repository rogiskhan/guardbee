from types import SimpleNamespace

import pytest

import guardbee
from guardbee import guard

KEY = b"k" * 32
T0 = 1_766_000_000


@guard(bind={"customer_id": "subject"})
def view_bill(customer_id: str, month: str):
    return "ok"


@guard(bind={"customer_id": "subject"}, confirm_if={"amount_cents": {"gt": 2000}})
def refund(customer_id: str, amount_cents: int, idempotency_key: str = ""):
    return "ok"


@guard(bind={"msisdn": "resources.msisdn"}, step_up=True)
def swap_sim(msisdn: str, new_iccid: str):
    return "ok"


@guard(bind={"customer_id": "subject"})
def change_owner(customer_id: str, new_owner: str):
    return "ok"


@pytest.fixture
def gb_env(monkeypatch):
    guardbee.configure(
        keyring=guardbee.Keyring({"k1": KEY}, signing_kid="k1"),
        audience="app",
        store=guardbee.MemoryStore(),
    )
    now = [T0]
    monkeypatch.setattr("guardbee.gate._now", lambda: now[0])

    def set_now(t):
        now[0] = t

    return set_now


@pytest.fixture
def tools():
    return SimpleNamespace(
        view_bill=view_bill, refund=refund, swap_sim=swap_sim, change_owner=change_owner
    )


@pytest.fixture
def login(gb_env):
    def _login(sub="cust-123", sid="s-1", **kw):
        params = dict(
            subject=sub,
            session_id=sid,
            tools=["view_bill", "refund", "swap_sim"],
            resources={"msisdn": ["+393330000001", "+393330000002"]},
            limits={"refund.amount_cents": 5000},
            budgets={"refund.amount_cents": {"max": 10000, "per": "day"}},
            ttl=900,
        )
        params.update(kw)
        return guardbee.issue(**params)

    return _login
