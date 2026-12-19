# guardbee threat model (v1)

This page says exactly what guardbee protects against, what it assumes, and where it stops. If you find a way past a protection listed here, please report it privately ([SECURITY.md](SECURITY.md)).

## Setting

A customer-facing LLM chatbot (telco, bank, utility, insurer) that can call tools acting on customer data and money.

## Attacker

- **The authenticated chatbot user**, using direct prompt injection. guardbee does **not** assume the user is benign.
- **The model is assumed fully compromised.** It may emit any tool name, any arguments, any number of calls.

## Trusted

- Your application's auth layer (it knows who the user is and issues capabilities).
- guardbee's code and the signing keys.
- The shared store (Redis), when configured as required below.

## Untrusted

Everything the model outputs.

## What v1 stops

| Attack | How |
|---|---|
| Identity swap (`customer_id=456`) | Bound args are filled from the signed `sub`. A different value is blocked and logged as an attack signal |
| Acting on a resource the user doesn't own (`swap_sim(msisdn=<someone else's>)`) | The value must be byte-identical to an id in the signed `resources` list |
| Calling tools outside the user's scope | The tool must be in the signed `tools` allowlist |
| Exceeding a per-call limit | Signed `limits` on integer args (minor units, never floats) |
| Salami attacks (many small calls), also across logins and new chats | Per-customer budgets keyed by `(sub, budget, UTC window)` and charged atomically before the tool runs |
| Forged or tampered capabilities | HMAC-SHA256, constant-time compare, strict parsing (no duplicate keys, unknown fields, padding variants or oversized tokens) |
| Expired capabilities, wrong session, wrong service | `exp`, `sid` and `aud` checked on every call |
| High-risk action with only a chat session | Step-up: a fresh strong login, bound to the exact call's digest, single use |
| Reusing a step-up approval or a confirmation | One-time ids consumed atomically in the store |

## Accepted limits (documented, not bugs)

- **HMAC means shared secrets.** Any code holding a key can mint capabilities for any subject. Mitigations: one key per receiving service (`kid` + `aud`); keys and `issue()` never reachable from tools. Asymmetric signing (Ed25519) is planned for phase 2.
- **Replay within TTL.** A stolen ordinary capability can be replayed until it expires (the `ttl` passed to `issue()`, at most `max_ttl`, 1 h by default) in the same session and service. Budgets cap the damage. Step-up tokens and confirmations are single-use.
- **Confirmation is not a defence against a malicious user.** The user is the one saying "yes". It guards against model mistakes only. Use step-up for real protection.
- **Store durability.** The in-memory store protects one process only: a restart or a second instance resets or splits budgets. With Redis, use `maxmemory-policy noeviction` and AOF persistence; `RedisCluster` is unsupported (multi-key script). If Redis loses data, budgets reset and single-use ids could be reused until their tokens expire. Amounts and budgets are capped at 2**53-1 minor units on both stores.
- **Failed tools don't refund usage.** Budgets, confirmations and step-up tokens are spent when the gate allows a call, before your tool runs. If the tool then fails, nothing is given back: the budget stays charged for that window, and the user needs a new confirmation or step-up to retry. Refunding automatically would allow double spending when a tool half-succeeds.

## Out of scope for v1

- Harm done in plain text (the bot *promising* something). Route commitments through guarded tools.
- Data returned by tools (output filtering is planned for phase 2).
- Indirect prompt injection in autonomous agents (phase 4).
- Non-Python callers, and a gateway or sidecar (a token spec and gateway are later work, phase 3; not v1).
- A classifier or guard model: none in the core, by design. It may come later as an optional extra, never as the decision maker.
- Physical AI (phase 5): later, it would gate only the skill/action layer and never replace certified safety controllers.

## Integrator duties

guardbee can't enforce these itself. The protections above hold only if:

1. Only your auth layer issues capabilities. Keys and `issue()` are never reachable from tools or anything the model influences.
2. Every path to a tool goes through the gate. Backends that act on customer data run `gb.verify()` + `gb.check()` themselves.
3. Session ids come from your auth middleware (never the request body or the model), with at least 128 bits of randomness.
4. Resource ids in capabilities use the canonical form your backend uses.
5. Budgets and single-use ids (confirmations, step-up tokens, step-up challenges) live in one store shared by every enforcing process, the decorator and any backend `gb.check(..., store=...)`, configured for durability. With separate stores each one accepts the same id once, so a confirmed call can be replayed across them.
6. Backends check the rule for the operation they actually perform and execute exactly the arguments `gb.check()` returns.
7. Side-effecting backends dedupe on `idempotency_key`.
8. Audit logs are shipped to protected, retained storage (logger `guardbee.audit`, level INFO: `logging.getLogger("guardbee.audit").setLevel(logging.INFO)` plus a handler).

Also:

- Step-up challenges (`StepUpRequired` objects) are server-side state. Never rebuild one from client data. To survive the OTP round-trip across workers, store `tool`, `call_args`, `action`, `challenge_id` and the session token server-side and rebuild with `gb.StepUpRequired(tool, call_args, action, challenge_id, gb.verify(token, session_id=sid))` (safe: the challenge is MAC-authenticated and bound to `call_args`). Re-run with `with gb.capability(new_token, session_id=sid): tool(**call_args)` using the stored `call_args`, never arguments the model regenerated.
- With MCP, set the capability inside the MCP server process; otherwise guarded calls block with `no_capability`.
- The `audit_args` hook receives a read-only mapping.
- A capability set with `gb.capability(...)` reaches asyncio tasks started inside the `with` block, but not plain threads or thread pools: guarded calls there block with `no_capability`. To run a guarded tool in a thread, use `asyncio.to_thread(...)` or `contextvars.copy_context().run(...)`.
- A tool's identity is its function name: keep guarded tool names unique.
- Give each app its own `audience` (`gb.configure(audience="billing")`). The default is `"app"`, so two services that share a secret would accept each other's tokens. Budgets are counted per audience, so apps can share one store.
- Call `gb.configure()` once at startup. `gb.check()` callers must pass every parameter.

Design rationale and review history: [docs/2026-12-18-guardbee-design.md](docs/2026-12-18-guardbee-design.md).
