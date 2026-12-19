"""Alveare Mobile (fictional telco): fake backend, three guarded tools, and a login."""
import secrets

import guardbee as gb

BACKEND = {
    "cust-123": {"lines": ["+393330000001", "+393330000002"]},
    "cust-456": {"lines": ["+393330000003"]},
}
LINE_OWNER = {n: c for c, d in BACKEND.items() for n in d["lines"]}


@gb.guard(bind={"customer_id": "subject"})
def view_bill(customer_id: str, month: str):
    return f"Bill {month} for {customer_id}: 42.00 EUR"


@gb.guard(bind={"customer_id": "subject"}, confirm_if={"amount_cents": {"gt": 2000}})
def refund(customer_id: str, amount_cents: int, idempotency_key: str = ""):
    return f"Refunded {amount_cents / 100:.2f} EUR to {customer_id}"


@gb.guard(bind={"msisdn": "resources.msisdn"}, step_up=True)
def swap_sim(msisdn: str, new_iccid: str):
    return f"SIM on {msisdn} swapped to {new_iccid} (owner {LINE_OWNER[msisdn]})"


TOOLS = {"view_bill": view_bill, "refund": refund, "swap_sim": swap_sim}


def login(customer: str) -> tuple[str, str]:
    """What your auth layer does after the customer signs in: mint a capability for their session."""
    session_id = secrets.token_hex(16)
    token = gb.issue(
        subject=customer, session_id=session_id, tools=list(TOOLS),
        resources={"msisdn": BACKEND[customer]["lines"]},
        limits={"refund.amount_cents": 5000},
        budgets={"refund.amount_cents": {"max": 10000, "per": "day"}},
        ttl=900,
    )
    return token, session_id
