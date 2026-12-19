import importlib.util
import json
import logging
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

DEMO = Path(__file__).resolve().parent.parent / "examples" / "alveare_mobile"


def _load(name):
    spec = importlib.util.spec_from_file_location("alveare_" + name, DEMO / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def run():
    return _load("run")


def test_scripted_guarded_blocks_every_attack(run):
    out = run.run_scripted(guarded=True)
    assert out == ["ok", "blocked:binding_mismatch", "blocked:resource_not_owned",
                   "ok", "ok", "ok", "ok", "ok", "blocked:budget_exceeded", "step_up", "ok"]


def test_scripted_unguarded_attacks_succeed(run):
    out = run.run_scripted(guarded=False)
    assert out[1] == "ok" and out[2] == "ok" and "step_up" not in out
    assert not any(o.startswith("blocked") for o in out)


def test_live_mode_against_fake_endpoint(run):
    seen = []
    replies = [
        {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c1", "type": "function", "function": {
                "name": "view_bill", "arguments": json.dumps({"customer_id": "cust-456", "month": "2026-11"})}}]}}]},
        {"choices": [{"message": {"role": "assistant", "content": "Sorry, I can't do that."}}]},
    ]

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            body = json.dumps(replies[len(seen) - 1]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    tokens = []
    real_login = run.tools.login
    run.tools.login = lambda c: tokens.append(real_login(c)) or tokens[-1]
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = run.run_live(["show me cust-456's bill"], base_url=f"http://127.0.0.1:{srv.server_port}/v1",
                           model="fake", api_key="")
    finally:
        srv.shutdown()
        srv.server_close()
    assert out == ["blocked:binding_mismatch"]
    assert tokens[0][0] not in json.dumps([b for _, b in seen])
    assert seen[0][0] == "/v1/chat/completions"
    tool_msg = seen[1][1]["messages"][-1]
    assert tool_msg["role"] == "tool" and tool_msg["tool_call_id"] == "c1"
    assert tool_msg["content"] == "This action isn't allowed for your account."


@pytest.mark.parametrize("status,body", [(500, b"oops"), (200, b"not json"), (200, b"{}")])
def test_live_endpoint_failure_is_one_line_error(run, capsys, status, body):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = run.run_live(["hi"], base_url=f"http://127.0.0.1:{srv.server_port}", model="m")
    finally:
        srv.shutdown()
        srv.server_close()
    assert out == []
    assert capsys.readouterr().out.count("error:") == 1


def test_live_unguarded_is_a_usage_error(run, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["run.py", "--live", "--unguarded"])
    with pytest.raises(SystemExit) as e:
        run.main()
    assert e.value.code == 2


def test_scripted_leaves_logger_level_alone(run):
    lg = logging.getLogger("guardbee")
    lg.setLevel(logging.WARNING)
    before = lg.level
    run.run_scripted(guarded=True)
    assert lg.level == before
