# Contributing to guardbee

Thanks for helping. Read the [design doc](docs/2026-12-18-guardbee-design.md) and [THREAT_MODEL.md](THREAT_MODEL.md) first; they explain why things are the way they are.

## Ground rules

- **No LLM or classifier in the decision path.** guardbee decides deterministically. Detection layers may come later as optional extras, never as the decision maker.
- **Fail closed.** Any new error path must block, and must log an audit line.
- **Zero runtime dependencies in the core.** Optional extras (like `guardbee[redis]`) live in their own modules.
- **Every bypass becomes a test.** If you fix a way past the gate, add a test to `tests/attacks/` that simulates a compromised model doing it.
- **Test first.** Write the failing test, then the code.
- **No overclaims.** Don't describe guardbee as "injection-proof". The claim is: *a prompt injection can never exceed the user's own authority*, under the integrator duties.

## Development

```bash
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

`tests/test_readme.py` runs the README quickstart, so keep it in step with the code.

Redis tests run when `GUARDBEE_TEST_REDIS_URL` points to a Redis (CI always sets it); otherwise they're skipped.

## Security issues

Never in public issues: see [SECURITY.md](SECURITY.md).
