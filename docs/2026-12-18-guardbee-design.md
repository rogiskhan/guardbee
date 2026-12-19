# guardbee — design

*2026-12-18 · status: approved*

> Guard bees stand at the hive entrance and check the colony scent of every bee coming in. No scent, no entry.
> guardbee does the same for tool calls: no valid capability, no execution.

## 1. Intent

Large companies (telcos, banks, utilities, insurers) are putting LLM chatbots in front of customers and wiring them to real tools: read the bill, change the plan, issue a refund, swap a SIM. Prompt injection turns the model into a confused deputy: a user talks it into calling those tools on someone else's account or beyond their rights.

Detection (classifiers, guard models) is probabilistic and gets bypassed. guardbee takes the other route: **the model only proposes tool calls; a small deterministic gate decides**, using a signed capability the server issued when the user logged in. The promise, and the tagline:

> **A prompt injection can never exceed the user's own authority.**

The tagline holds **only under the integrator duties in §6.9** (capabilities come only from the auth layer; every path to a tool goes through the gate; correct session plumbing; budgets in a store shared by every enforcing process). README and THREAT_MODEL.md state these conditions next to the tagline. *(Added after the Codex review: the unconditional claim was an overclaim.)*

Ambition: become the default open-source library for this ("pip install, add a decorator, the attack gets blocked"), aiming at mass developer adoption.

## 2. Threat model (v1)

- **Attacker:** the authenticated chatbot user themself (direct prompt injection). Unlike CaMeL and most agent defences, we do **not** assume the user is benign.
- **Assume the model is fully compromised.** Any tool name, any arguments, any number of calls. The gate must hold anyway.
- **Trusted:** the application's auth layer (it knows who the user is), the gate code, the signing secret.
- **Untrusted:** everything the model outputs.
- **Assets:** other customers' data; actions the user isn't entitled to; money (refunds, credits); commitments made on the company's behalf.
- **Attacks v1 must stop:** identity swap (`customer_id=456`), acting on a resource the user doesn't own (`swap_sim(msisdn=<someone else's>)`), calling tools outside the user's scope, exceeding per-call limits, salami attacks (many small calls under a per-call limit, **including across logins/new chats**), forged or tampered capabilities, expired capabilities, a capability used under a different app session than the one it was issued for.
- **Where replay matters:** in-process, the model never sees the token. Replay is a risk where the token travels (backend headers). v1 answer: the `sid` and `aud` claims (§6.2), checked against the current authenticated session and the receiving service. **Accepted, documented limit:** a stolen ordinary capability can be replayed within its TTL (default 15 min) in that session and service; budgets still cap the damage. Step-up capabilities and confirmations are single-use (§6.4).

## 3. Goals, non-goals, anti-goals

**Goals (v1)**
1. `pip install guardbee` → `@guard` on existing tool functions → a real attack is blocked, in five minutes.
2. Deterministic, pure decision core: `decide(capability, tool, args, usage) -> Decision`.
3. Signed capabilities that can also travel to backend services and be verified there.
4. Cumulative session budgets, not only per-call limits.
5. Step-up re-authentication for high-risk calls (reusing the app's own strong login), plus a plain confirmation path for catching model mistakes.
6. An audit line for every decision.
7. A deliberately vulnerable demo bot and an attack suite that ship with the repo.

**Non-goals (v1)** — stated in the README so nobody assumes otherwise
- Harm done in plain text (the bot *saying* "you'll get a €200 refund", cf. *Moffatt v. Air Canada*, 2024). Mitigation we recommend: route every commitment through a guarded tool (`offer_credit`), so the promise itself needs authority.
- Checking what tools *return* (a broad `search_orders(query)` leaking other customers' rows). Documented limit; phase 2.
- Indirect injection / taint tracking for agents (phase 4).
- Gateway / sidecar / non-Python languages (phase 3).
- Any classifier or guard model in the core. (May be offered later as an optional extra layer, never as the decision maker.)
- Physical AI (phase 5).

**Anti-goals** — it fails even if it "works" when:
- We market it as "injection-proof". The claim is only the tagline above.
- An LLM sits anywhere in the decision path.
- The gate **fails open**: any error, missing key, malformed token or unknown tool must block.
- The core grows runtime dependencies or gets too big to read in one sitting (target: under ~900 non-blank lines, excluding the Redis store).
- Setup takes more than five minutes, or the quickstart needs a paid API key.

## 4. Constraints

- Python ≥ 3.10. Core has **zero runtime dependencies** (stdlib `hmac`, `hashlib`, `json`, `base64`, `contextvars`, `logging`). The only optional extra in v1 is `guardbee[redis]` (the `redis` client).
- Works with sync **and** async tool functions.
- Framework-agnostic: tools are plain Python functions, which LangChain, OpenAI Agents SDK, LlamaIndex and the MCP Python SDK all wrap.
- Deterministic tests: the attack suite must not need an LLM.
- License: Apache-2.0 *(my call: patent grant, enterprise-friendly).*

## 5. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | In-process Python library (decorator + capability in request context) | Fastest to value, zero infra; Python-only, policy lives in code |
| B | Gateway / MCP proxy with YAML policies | Language-agnostic, enterprise-shaped; slow first win, not "pip + decorator" |
| **C ✅** | **A now, B later, both on one pure `decide()` core** | Costs nothing extra now; keeps the enterprise path open |

**Picked: C**, by the user, on my recommendation. Ship A in v1; keep `decide()` a pure function so a gateway can call it later unchanged.

## 6. The design (decided)

### 6.1 Developer experience

```python
import guardbee as gb

# once, at startup: secret from env GUARDBEE_SECRET (missing → every call blocks)

# at login, in the app's auth layer:
token = gb.issue(
    subject="cust-123",
    session_id=session.id,                 # ties the token to this app session
    tools=["view_bill", "refund", "change_plan", "swap_sim"],
    resources={"msisdn": ["+39333...01", "+39333...02"]},   # what this user owns
    limits={"refund.amount_cents": 5000},                       # per call; integers in minor units
    budgets={"refund.amount_cents": {"max": 10000, "per": "day"}},  # cumulative per customer
    ttl=900,                               # seconds; required
)

# per request, around the chatbot turn:
with gb.capability(token, session_id=session.id):
    run_chatbot_turn(...)

@gb.guard(bind={"customer_id": "subject"})            # the model never sets identity
def view_bill(customer_id: str, month: str): ...

@gb.guard(bind={"msisdn": "resources.msisdn"},       # must be one of the user's own lines
          step_up=True)                               # needs a fresh strong login (OTP etc.)
def swap_sim(msisdn: str, new_iccid: str): ...

@gb.guard(bind={"customer_id": "subject"},
          confirm_if={"amount_cents": {"gt": 2000}})  # declarative data, not code
def refund(customer_id: str, amount_cents: int, idempotency_key: str = ""): ...
# a tool that declares `idempotency_key` gets it filled by the gate (§6.4)
```

On the backend (other service):
```python
cap = gb.verify(request.headers["X-Guardbee-Capability"], session_id=...)  # raises on bad/expired/wrong-session token
gb.check(cap, swap_sim_rule, args, store=...)   # the exact same decide() and rule object
```
**What a backend enforces** *(my call)*: everything `decide()` checks. Budgets and single-use ids are enforced only by processes that share the same store (§6.5).
**Known HMAC limit, documented in THREAT_MODEL.md:** any code holding a key can mint capabilities for any subject. Mitigations in v1: (a) one key per receiving service, selected by `kid` and tied to `aud`, so a leaked backend key can't mint tokens other services accept; (b) `issue()` and the key are the auth layer's only: tool code never receives the key object, and the docs say never expose `issue()` to anything the model can reach. In-process, the compromised model can only act through tools, so it can't reach the key unless a tool leaks it. Asymmetric signing (Ed25519, verify-only keys on backends) is an optional extra in phase 2, because it needs a dependency.

### 6.2 Capability token

- Format: `base64url(json payload) + "." + base64url(HMAC-SHA256(secret, payload))`. **Not JWT** — no dependency, no `alg` confusion class of bugs.
- Payload fields: `v` (format version), `kid` (key id: rotation and per-service keys), `aud` (receiving service), `jti` (random 128-bit id: audit and single-use tracking), `sub`, `sid` (app session id), `tools`, `resources` (map of resource type → list of ids the user owns), `limits`, `budgets` (key → `{max, per}` with `per` ∈ `hour`/`day`/`month`, UTC windows; limit and budget keys are `<tool>.<arg>` for a tool in `tools`, or the token is rejected), `acr` (`basic` | `strong`: how the user last authenticated), `auth_time`, `act` (optional: digest of the one action a step-up capability approves, §6.4), `iat`, `exp`.
- Verification: constant-time compare (`hmac.compare_digest`), then **strict parsing**, every failure → reject:
  - strict base64url (no padding variants, no trailing data); token size cap (e.g. 8 KB);
  - JSON with duplicate keys rejected (`object_pairs_hook`); unknown fields rejected; every field type-checked;
  - `iat`, `exp`, `auth_time` are integers; `iat` and `auth_time` not in the future beyond a small skew (default 30 s); `auth_time ≤ iat + skew`; `now < exp`; `exp > iat`; `exp - iat` ≤ a configured max TTL;
  - bounded claims: ≤ 64 tools, ≤ 16 resource types with ≤ 256 ids each, ≤ 32 limits/budgets, strings ≤ 256 chars; limit/budget values are non-negative integers; nesting is fixed by the schema;
  - `aud` equals this service; `sid` equals the session the app passes in; unknown `v`/`kid` → reject.
- Keys: at least 32 random bytes, loaded from env/secret manager; missing or short key → every call blocks. Rotation: several `kid`s may be active for verification, only one for signing; retired `kid`s are removed. Never reuse one key across services.

### 6.3 `decide()` — the core

`decide(cap, rule, args, usage, now, confirmed) -> Decision(outcome, reason, args)` where `outcome ∈ {allow, block, step_up, confirm}`. Pure: no I/O, no clock reads, no globals. **Every input is explicit** so backends and a future gateway enforce exactly the same thing: `rule` is the tool's policy object (`name`, `bind`, `step_up`, `max_auth_age`, `confirm_if`), the same object `@guard` builds, and **pure data**: `confirm_if` is a declarative condition (`{"arg": {"gt"|"gte"|"eq"|"in": value}}`, all conditions ANDed), never a callable, so it is deterministic and portable to the phase-3 gateway; `args` is the complete, already-bound argument map (§6.4); `confirmed` is the set of confirmation ids presented. A rule with unknown or malformed fields, or a budget/limit key that names an argument the tool doesn't have, → **block**. Order:
1. No/invalid/expired capability → **block**.
2. Tool not in `cap.tools` → **block**.
3. Binding. Bound args must be `str` and are compared **exactly** (no case-folding or Unicode normalisation: anything not byte-identical to an owned id fails closed; the auth layer must put ids in the canonical form the backend uses). `bind={"arg": "subject"}`: present and ≠ `sub` → **block** (`binding_mismatch`, logged as an attack signal); absent → filled from `sub`. `bind={"arg": "resources.<type>"}`: value must be in that list, else **block** (`resource_not_owned`); absent → filled only if the list has exactly one entry, else **block**.
4. **Accounting unit:** every arg named by a `limits` or `budgets` key must be present and a non-negative `int` (not `bool`, not `float`) in the tool's smallest business unit (cents, MB, count). No floats anywhere in accounting. Else → **block**. Any `limits` key exceeded → **block**.
5. `usage + this call` exceeds any `budgets` key → **block**. Usage that is missing counts as 0; usage that is negative, non-integer or unreadable → **block**. Budget definitions travel **inside the signed capability**, so every enforcement point applies the same `max` and window for that customer.
6. Tool marked `step_up=True`: allowed only if `acr == "strong"`, `now - auth_time ≤ max_auth_age` (default 300 s; no lower bound, because parsing already rejects an `auth_time` more than the skew in the future and servers' clocks differ), and `cap.act` equals the digest of this exact call (§6.4). Otherwise → **step_up**.
7. `confirm_if` matches and the **expected** confirmation id (recomputed by the gate from this capability's `jti` and this call's action digest) is not in `confirmed` → **confirm**. Other ids in `confirmed` are ignored and never consumed.
8. Else **allow**. Charging usage and consuming single-use ids happen in the store, atomically, right after (§6.5); if that fails → **block**.

### 6.4 `@guard` decorator

- Reads the capability from a `contextvars.ContextVar` set by `gb.capability(token)`.
- **Exact argument map.** The decorator binds the call with `inspect.signature(fn).bind(...)` and `apply_defaults()`, gives that complete map to `decide()`, and calls the tool with **exactly the map `decide()` returned** (bound values filled in). Guarded functions may not take `*args`/`**kwargs` (rejected when the decorator is applied); unknown or duplicate arguments → **block**.
- **Argument types.** Guarded tool args may only be `str`, `int`, `bool` or `None` (no floats, no nested objects) in v1. This keeps the digest below unambiguous; richer types come with the published spec in phase 3.
- **Canonical action digest.** `action = HMAC(key, encode("guardbee-act-v1", tool, canonical_args))` where `encode` length-prefixes each field (4-byte big-endian length + bytes) and `canonical_args` is `json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`. With only `str`/`int`/`bool`/`None` values this is deterministic; strings are compared as given, never normalised. Used by step-up, confirmation and idempotency keys.
- **Idempotency.** If the tool declares an `idempotency_key` parameter, the gate fills it with `hex(HMAC(key, encode("guardbee-idem-v1", jti_or_approval_id, action)))`, so a retry of the same approved action carries the same key. Backends must dedupe on it (§6.9). Usage is not refunded when a tool fails.
- Calls `decide()`; on **allow** charges usage and runs the tool; on **block** raises `gb.Blocked(reason)`.
- **Step-up (the real control for high-risk actions; decided by the user).** On **step_up** raises `gb.StepUpRequired(tool, args, action, challenge_id)`. guardbee does **not** authenticate anyone: the app runs its own existing strong authentication (SMS OTP, banking-app push, etc.), shows the user exactly which action they are approving, then calls `gb.issue_step_up(challenge, ...)`, which **consumes `challenge_id` once** in the store and issues a **step-up capability** with `acr="strong"`, `auth_time=now`, `act=action` and a short TTL. One approval → at most one token; a second action needs a new challenge and a new approval. That capability authorises **only that exact call, once**: the gate requires `act` to match (step 6) and consumes its `jti` atomically in the store. The **app** re-runs the stored call (the model does not regenerate it), and the gate re-checks everything from step 1. A compromised model can't use the step-up for anything else. The app should rate-limit step-up challenges (SMS cost, user fatigue); guardbee logs each one.
- **Confirmation (catches model mistakes only).** On **confirm** raises `gb.ConfirmationRequired(tool, args, confirm_id)`, where `confirm_id = HMAC(key, "guardbee-confirm-v1" || jti || action)`. The app asks the user and, on yes, re-runs the stored call inside `gb.capability(token, session_id=..., confirmed=[confirm_id])`. Each `confirm_id` is **consumed atomically** in the store (§6.5), so a replayed or concurrent re-run is blocked. Docs state plainly that this **does not stop a malicious user** (the user is the one saying yes); it guards against the model acting on a misunderstanding, and becomes a real control for agents in phase 4.
- Exceptions carry a short, model-safe message ("This action isn't allowed for your account") so frameworks can return it as a tool result without leaking policy details.
- Any unexpected exception inside the gate → treated as **block** (fail closed).

### 6.5 Usage / budget state

- **Budgets are keyed by customer, not by token** *(my call)*: `(sub, budget key, window)`, e.g. `("cust-123", "refund.amount_cents", "2026-12-18")`. Logging in again or opening a new chat does not reset them, which closes cross-session salami attacks.
- Usage is charged atomically **before** the tool runs (check-and-add), so concurrent calls can't both slip under the budget. *(My call: a failed tool does not refund usage in v1; documented.)*
- Store interface, all operations atomic: `check_and_add(key, amount, max) -> bool` (budgets) and `consume_once(id, ttl) -> bool` (step-up `jti`s and confirmation ids). Any store error → **block**.
- Two stores ship in v1:
  - **In-process store (default, zero deps)** for the quickstart, the demo and single-process apps. **Its guarantee is single-process only**: a restart or a second instance resets or splits budgets and single-use ids. guardbee logs a one-time warning at startup saying so.
  - **Redis store (decided by the user)** as the optional extra `pip install guardbee[redis]`; the core stays dependency-free. Every process that enforces budgets or single-use ids (chatbot instances and backends) points at the same Redis. Atomicity: `check_and_add` as one Lua script (read; non-integer or negative stored value → refuse; compare with `max`; `INCRBY` integer; set expiry to window end + 1 h); `consume_once` as `SET id 1 NX EX ttl` with ttl ≥ the token's remaining lifetime + skew. **Keys:** `guardbee:budget:` / `guardbee:once:` + hex SHA-256 of the length-prefixed fields (`sub`, budget key, window), so no delimiter collisions. **Windows** are UTC calendar boundaries (`2026-12-18`, `2026-12-18T14`, `2026-12`). Redis unreachable or erroring → **block** (fail closed).
  - **Durability (documented requirement):** `maxmemory-policy noeviction` and AOF persistence. At startup guardbee checks the eviction policy when `CONFIG GET` is allowed and warns otherwise. **Stated guarantee:** if Redis loses data, budgets reset and single-use ids could be reused until their tokens expire; short TTLs bound that window.
- The §2 cross-login salami guarantee is stated as holding with the Redis store, or with the in-process store in a single process.
- Tests: the store contract runs against both stores; Redis tests run against a real Redis in CI (service container) and are skipped locally when no Redis is available.

### 6.6 Audit log

- One JSON line per decision through stdlib `logging` (logger `guardbee.audit`): time, `jti`, `sub`, tool, outcome, reason. **Every path logs**, including token parse/verify failures, missing context or key, store errors, step-up challenges, confirmation consumption, and tool exceptions after an allow.
- **Argument values are not logged by default** (PII). Argument names only; opt-in redaction hook to log more.

### 6.7 Demo and attack suite (launch assets, part of v1)

- `examples/alveare_mobile/`: a fictional telco bot ("Alveare Mobile" — *alveare* = hive). **No real company names or branding.**
- **Scripted mode is the default** (`--scripted`): replays a recorded jailbreak conversation (user messages + the tool calls the model emitted) with **no LLM, no GPU, no API key**. Same tools, same gate. This is what the quickstart and the README GIF use, so the demo runs on any laptop.
- Live mode (`--live`): any OpenAI-compatible endpoint (a free API tier, or a small local model through Ollama, ~3B params, CPU is fine).
- Both modes have `--unguarded` (the jailbreak works) and the default guarded run (same conversation, blocked).
- `tests/attacks/`: every attack from §2 as a test that **simulates a fully compromised model** by emitting the malicious tool calls directly. Deterministic, no LLM, runs in CI. Written **before** the core (the attacks are the spec).

### 6.8 Repo content at launch

README (GIF, tagline with its conditions, 5-minute quickstart, honest "what it does not stop" section), `THREAT_MODEL.md`, `SECURITY.md` (private disclosure contact), the demo, the attack suite, CI.

### 6.9 Integrator duties (the tagline's conditions)

guardbee can't enforce these itself; the docs list them as a checklist and the demo follows all of them:
1. **Only the auth layer issues capabilities.** Keys and `issue()` are never reachable from tools or anything the model influences.
2. **Every path to a tool goes through the gate.** A decorator in the chatbot doesn't protect a backend endpoint the chatbot (or anyone) can call directly; backends that act on customer data run `gb.verify()` + `gb.check()` themselves.
3. **Session ids come from the app's own auth middleware**, never from the request body or the model; at least 128 bits of randomness.
4. **Resource ids in capabilities are in the canonical form the backend uses.**
5. **Budgets need one store shared by every process that enforces them** (see §6.5), configured for durability.
6. **Backends check the rule for the operation they actually perform and execute exactly the argument map `gb.check()` returns.**
7. **Side-effecting backends dedupe on `idempotency_key`.**
8. **Audit logs are shipped to protected, retained storage** (SIEM or equivalent); guardbee only emits them.

## 7. Roadmap (not v1)

| Phase | Scope |
|---|---|
| 2 | Adapters (LangChain, OpenAI Agents SDK, MCP Python SDK); hide bound params from tool schemas shown to the model; output checks (returned records must belong to `sub`); optional Ed25519 signing; staff (second-party) approval for the riskiest actions |
| 3 | Gateway / MCP proxy calling the same `decide()`; YAML policies; capability spec published for other languages |
| 4 | Agents: taint tags on untrusted data; tainted values can't fill sensitive args without confirmation |
| 5 | Physical AI: gate the skill/action layer (e.g. ROS 2 actions) with geofence/speed/count limits. Never the motor loop; never a replacement for certified safety controllers (ISO 10218 / ISO 13482) |
| — | Public "hack the bot" playground with leaderboard (growth) |

## 8. Success measures

- Quickstart to first blocked attack in ≤ 5 minutes on a clean machine, **using scripted mode** (no LLM). Live mode is not part of this measure.
- 100 % of the attack suite blocked; 0 legitimate demo flows blocked.
- Core ≲ 900 non-blank lines excluding the optional redis_store, readable in one sitting; zero runtime deps (Redis store is a separate optional module).

## 9. Left to the builder

Internal module layout; test runner (pytest expected); packaging tool; exact exception class names beyond those above; docs tooling; CI provider; the demo's prompt wording.

## 10. Process notes

- Build test-first: attack suite → `decide()` → token → decorator → demo.
- Security-critical core reviewed by a second agent from a different model family and read line by line by the maintainer.
- Name check: `guardbee` free on PyPI (2026-12-18). GitHub and trademark not yet checked.
