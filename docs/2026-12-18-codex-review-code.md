# Codex code review (v1 source)

- **Date:** 2026-12-18
- **Tool:** codex-cli 0.179.0, read-only, with the source and the design doc inlined in the prompt.
- **Scope:** `src/guardbee/` as supplied (no tests or store contract tests were included).

## Result

No concrete bypass found. Areas checked: token parsing and signature verification, argument binding, per-call limits, budget accounting and concurrency, action digests, type handling, error handling. Step-up and confirmation paths fail closed when the store fails. The conclusion holds under the stated assumptions: the integrator follows the design's §6.9 duties, uses a shared durable store, and all tool execution goes through the gate.

## Finding

Confirmation ids, step-up token ids and step-up challenges are single-use only if every enforcing process shares one store. `check()` accepts a caller-supplied `store`; two backends with separate stores would each accept the same confirmed call once, so it could be replayed across them.

**Resolution:** integrator duty 5 (README, THREAT_MODEL) now says budgets *and* single-use ids live in one store shared by every enforcing process, and the backend section says to pass the same store the gate uses or omit `store=`. No code change.
