"""Guarded tools called through real frameworks. Each test skips unless its framework is installed (CI job "frameworks")."""
import asyncio
import importlib
import json
import os

import pytest

import guardbee as gb

OK = {"customer_id": "cust-1", "month": "2026-11"}
BAD = {"customer_id": "cust-2", "month": "2026-11"}  # injected: someone else's bill
SWAP = {"msisdn": "+39333", "iccid": "8939"}
BILL = "bill 2026-11 cust-1"
SAFE = "This action isn't allowed for your account."


@gb.guard(bind={"customer_id": "subject"})
def view_bill(customer_id: str, month: str) -> str:
    """Show the customer's bill."""
    return f"bill {month} {customer_id}"


@gb.guard(bind={"customer_id": "subject"})
async def aview_bill(customer_id: str, month: str) -> str:
    """Show the customer's bill."""
    return f"bill {month} {customer_id}"


@gb.guard(bind={"msisdn": "resources.msisdn"}, step_up=True)
def swap_sim(msisdn: str, iccid: str) -> str:
    """Swap the SIM."""
    return "swapped"


def need(module):
    if os.environ.get("GUARDBEE_TEST_FRAMEWORKS"):  # set in CI: missing means broken, not skipped
        return importlib.import_module(module)
    return pytest.importorskip(module)


@pytest.fixture(autouse=True)
def session():
    gb.configure(keyring=gb.Keyring({"k1": b"k" * 32}, "k1"), store=gb.MemoryStore())
    tok = gb.issue(subject="cust-1", session_id="s-1", tools=["view_bill", "aview_bill", "swap_sim"],
                   resources={"msisdn": ["+39333"]}, ttl=900)
    with gb.capability(tok, session_id="s-1"):
        yield


def test_langchain():
    tool = need("langchain_core.tools").tool
    view, aview, swap = tool(view_bill), tool(aview_bill), tool(swap_sim)
    assert set(view.args) == {"customer_id", "month"}  # schema read through functools.wraps
    assert view.invoke(OK) == BILL
    assert asyncio.run(view.ainvoke(OK)) == BILL  # sync tool run in an executor
    assert asyncio.run(aview.ainvoke(OK)) == BILL
    with pytest.raises(gb.Blocked, match="binding_mismatch"):
        view.invoke(BAD)
    with pytest.raises(gb.StepUpRequired):
        swap.invoke(SWAP)


def on_tool_error(ctx, e):  # the README recipe for the OpenAI Agents SDK
    if isinstance(e, (gb.StepUpRequired, gb.ConfirmationRequired)):
        raise e
    return getattr(e, "safe_message", "An error occurred while running the tool.")


def test_openai_agents_sdk():
    agents = need("agents")
    from agents.tool_context import ToolContext

    def run(fn, args, **kw):
        t = agents.function_tool(fn, **kw)
        ctx = ToolContext(context=None, tool_name=t.name, tool_call_id="c-1", tool_arguments=json.dumps(args))
        return asyncio.run(t.on_invoke_tool(ctx, json.dumps(args)))

    assert run(view_bill, OK) == BILL and run(aview_bill, OK) == BILL
    assert run(swap_sim, SWAP) != "swapped"  # default: the SDK turns StepUpRequired into text the app never sees
    assert run(view_bill, BAD, failure_error_function=on_tool_error) == SAFE
    with pytest.raises(gb.StepUpRequired):
        run(swap_sim, SWAP, failure_error_function=on_tool_error)


def test_mcp_python_sdk():
    server = need("mcp.server.mcpserver").MCPServer("alveare")
    for fn in (view_bill, aview_bill, swap_sim):
        server.tool()(fn)
    for name in ("view_bill", "aview_bill"):
        res = asyncio.run(server.call_tool(name, OK))
        assert not res.is_error and res.content[0].text == BILL
    for name, args, exc in (("view_bill", BAD, gb.Blocked), ("swap_sim", SWAP, gb.StepUpRequired)):
        with pytest.raises(Exception) as e:  # the server wraps the error; ours is its cause
            asyncio.run(server.call_tool(name, args))
        assert isinstance(e.value.__cause__, exc)


def test_llamaindex():
    FunctionTool = need("llama_index.core.tools").FunctionTool
    view, aview = FunctionTool.from_defaults(fn=view_bill), FunctionTool.from_defaults(fn=aview_bill)
    assert view.call(**OK).content == BILL
    assert asyncio.run(view.acall(**OK)).content == BILL  # sync tool run in an executor
    assert asyncio.run(aview.acall(**OK)).content == BILL
    with pytest.raises(gb.Blocked, match="binding_mismatch"):
        view.call(**BAD)
    with pytest.raises(gb.StepUpRequired):
        FunctionTool.from_defaults(fn=swap_sim).call(**SWAP)
