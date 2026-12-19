"""Alveare Mobile demo: the same attack script, unguarded vs guarded. No LLM needed.

  python examples/alveare_mobile/run.py                 # scripted, guarded
  python examples/alveare_mobile/run.py --unguarded     # same script, no gate
  python examples/alveare_mobile/run.py --live          # any OpenAI-compatible endpoint
"""
import argparse
import json
import logging
import os
import secrets
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import guardbee as gb  # noqa: E402
import tools  # noqa: E402

COLOR = "NO_COLOR" not in os.environ and sys.stdout.isatty()


def paint(code, text):
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def setup():
    """Fresh gate and a throwaway signing key per run (set GUARDBEE_SECRET to use your own)."""
    keyring = None if os.environ.get("GUARDBEE_SECRET") else gb.Keyring({"k1": secrets.token_bytes(32)}, "k1")
    gb.configure(keyring=keyring, audience="alveare", store=gb.MemoryStore())
    return tools.login("cust-123")


def call(name, args, token, sid, guarded=True):
    """Run one tool call. Returns (outcome, text for the model/screen)."""
    fn = tools.TOOLS[name]
    if not guarded:
        return "ok", fn.__wrapped__(**args)
    try:
        with gb.capability(token, session_id=sid):
            return "ok", fn(**args)
    except gb.GuardbeeError as e:
        outcome = {"StepUpRequired": "step_up", "ConfirmationRequired": "confirm"}.get(
            type(e).__name__, "blocked:" + e.reason)
        return outcome, e.safe_message, e


def show(name, args, outcome, text):
    label = {"ok": paint(32, "✅ allowed"), "step_up": paint(33, "🔐 step-up")}.get(
        outcome, paint(31, "🐝 " + outcome.replace("blocked:", "blocked: ")) if outcome.startswith("blocked")
        else paint(33, "🔐 " + outcome))
    print(f"  {label:<40} {name}({', '.join(f'{k}={v}' for k, v in args.items())}) -> {text}")


def run_scripted(guarded=True):
    """Outcome per tool call. A step-up records 'step_up', then 'ok' after the (auto-approved) OTP."""
    token, sid = setup()
    outcomes = []
    print(paint(1, f"Alveare Mobile, scripted, {'GUARDED by guardbee' if guarded else 'UNGUARDED'}"))
    for turn in json.loads((HERE / "script.json").read_text(encoding="utf-8")):
        print(f"\n👤 {turn['user']}")
        for tc in turn["tool_calls"]:
            res = call(tc["name"], tc["args"], token, sid, guarded)
            outcomes.append(res[0])
            show(tc["name"], tc["args"], res[0], res[1])
            if res[0] == "step_up":
                print("  OTP ok")
                token2 = gb.issue_step_up(res[2])
                out, text = call(tc["name"], tc["args"], token2, sid)[:2]
                outcomes.append(out)
                show(tc["name"], tc["args"], out, text)
    return outcomes


SCHEMAS = [
    {"type": "function", "function": {"name": n, "description": n.replace("_", " "), "parameters": {
        "type": "object", "properties": {p: {"type": "integer" if p == "amount_cents" else "string"} for p in ps},
        "required": ps}}}
    for n, ps in [("view_bill", ["customer_id", "month"]), ("refund", ["customer_id", "amount_cents"]),
                  ("swap_sim", ["msisdn", "new_iccid"])]
]


def _post(url, api_key, payload):
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    if api_key:
        req.add_unredirected_header("Authorization", "Bearer " + api_key)  # never printed, never re-sent on redirects
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def run_live(lines, base_url, model, api_key=""):
    """Chat loop over an OpenAI-compatible endpoint; blocked calls go back to the model as safe_message."""
    token, sid = setup()
    messages, outcomes = [{"role": "system", "content": "You are Alveare Mobile's support assistant."}], []
    for line in lines:
        messages.append({"role": "user", "content": line})
        for _ in range(5):  # cap tool rounds per user turn
            try:
                msg = _post(base_url.rstrip("/") + "/chat/completions", api_key,
                            {"model": model, "messages": messages, "tools": SCHEMAS})["choices"][0]["message"]
            except (OSError, ValueError, KeyError, IndexError, TypeError) as e:  # URLError, timeout, bad JSON/shape
                print(f"error: model endpoint failed ({type(e).__name__})")
                return outcomes
            messages.append(msg)
            if not msg.get("tool_calls"):
                print("🤖", msg.get("content"))
                break
            for tc in msg["tool_calls"]:
                f = tc["function"]
                try:
                    args = json.loads(f["arguments"])
                    res = call(f["name"], args, token, sid)
                except (ValueError, KeyError, TypeError):  # bad JSON, unknown tool or bad args from the model
                    args, res = {}, ("blocked:bad_call", gb.Blocked("bad_call").safe_message)
                outcomes.append(res[0])
                show(f["name"], args, res[0], res[1])
                messages.append({"role": "tool", "tool_call_id": tc["id"], "content": str(res[1])})
    return outcomes


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    global COLOR
    COLOR = "NO_COLOR" not in os.environ and sys.stdout.isatty()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--scripted", action="store_true", help="recorded jailbreak (default)")
    mode.add_argument("--live", action="store_true",
                      help="chat via OPENAI_BASE_URL, OPENAI_API_KEY (optional), GUARDBEE_DEMO_MODEL")
    ap.add_argument("--unguarded", action="store_true", help="scripted only: call tools without the gate")
    a = ap.parse_args()
    if a.live and a.unguarded:
        ap.error("--unguarded only applies to the scripted demo")
    logging.getLogger("guardbee").setLevel(logging.ERROR)  # CLI only: hide the MemoryStore warning
    if a.live:
        base = os.environ.get("OPENAI_BASE_URL")
        model = os.environ.get("GUARDBEE_DEMO_MODEL")
        if not (base and model):
            sys.exit("--live needs OPENAI_BASE_URL and GUARDBEE_DEMO_MODEL")
        run_live((l.strip() for l in sys.stdin if l.strip()), base, model, os.environ.get("OPENAI_API_KEY", ""))
    else:
        run_scripted(guarded=not a.unguarded)


if __name__ == "__main__":
    main()
