## Findings, ranked by severity

### Critical

1. **Capability issuance still trusts integrator isolation (§§6.1, 6.9).** The revision documents that only the auth layer should reach `issue()` and the keys, but does not enforce that boundary. If a model-influenced tool path can invoke issuance or access a signing key, it can mint a capability for any subject, service, tool, resource, and limit. Per-service keys and `aud` constrain where a key works; they do not constrain which subjects or permissions its holder can issue.

2. **The Redis budget script has no defined accounting unit or numeric constraints (§§6.3, 6.5).** The document validates budgeted arguments as finite, non-negative numbers, but does not define whether a configured budget is an amount or a counter, how `max` and stored usage are validated, or how floating point values are represented. `INCRBYFLOAT` can therefore account for values differently from the tool’s real business effect, and malformed or inconsistent policy/store values may undermine the cap. This needs a precise, consistent accounting contract before the budget guarantee is meaningful.

### High

3. **Step-up approval can be replayed as a new call if the app reissues a token for the same action (§6.4).** The `act` claim binds a step-up capability to one action, and consuming its `jti` prevents reuse of that capability. But the design does not say the app must reuse the original step-up token or prevent issuing another token for the same approval. If the approval flow can mint a fresh token with the same `act`, the action can be executed again. The app’s approval record must be one-time and bound to the exact action, or token issuance must be constrained to that record.

4. **Action and confirmation digests lack a complete, unambiguous canonical encoding (§6.4).** Sorted keys and compact JSON are not a full canonicalization specification: number serialization, negative zero, Unicode handling, and string escaping can vary across implementations. The concatenated HMAC inputs also do not specify length-delimited fields. If the app, gate, and backend compute different digests, action binding or confirmation can fail inconsistently. Define a single canonical encoding and domain-separated, unambiguous field encoding.

5. **`confirm_if` is executable policy code inside the decision path (§§6.3–6.4).** The rule permits a callable predicate, but does not specify its purity or constrain side effects and exceptions. A stateful predicate can return different results between retries, and an exception must be guaranteed to block. For reproducible enforcement across backends, confirmation conditions should be represented as validated policy data or otherwise have a strict deterministic contract.

6. **Redis key construction and expiry semantics are incomplete (§6.5).** The store keys are namespaced, but the encoding of `sub`, budget keys, windows, and single-use IDs is unspecified. Delimiter collisions or inconsistent escaping can merge unrelated budgets or IDs. Also, setting expiry “to the end of the window” needs defined UTC boundary behavior and a safe TTL, especially for `consume_once`; Redis eviction or data loss can reset budgets and allow previously consumed IDs again. Define key encoding, window semantics, and required Redis persistence/eviction configuration or state the resulting guarantee.

7. **Backend parity still depends on the caller supplying trusted context and the right rule (§§6.1, 6.3, 6.9).** The backend example passes `session_id`, `swap_sim_rule`, `args`, and `store` from application code. The library cannot ensure these correspond to the current authenticated request, the actual endpoint/tool, or the exact arguments ultimately executed. If a backend verifies a token against its own `sid` but checks one rule and executes a different operation or argument map, the gate does not protect that operation. Section 6.9 acknowledges integration duties, but the “same decide()” claim remains conditional on exact enforcement wiring.

8. **Store atomicity does not cover execution; retries can create duplicate effects (§§6.4–6.5).** Usage is charged before the tool runs and a step-up `jti` or confirmation ID is consumed after the decision. A crash or timeout between those steps and the actual business effect can leave usage consumed without action; if the app retries with a fresh capability or confirmation, the effect may occur twice. The doc states failed calls do not refund usage, but does not define idempotency for side-effecting tools. For bank/telco actions, an idempotency key or equivalent business transaction record belongs in v1.

### Medium

9. **Budget accounting can be split across keys or policies even with shared Redis (§6.5).** Budgets are keyed by `(sub, budget key, window)`, but the document does not require the budget key and policy to be consistent across tools/services, or that every enforcement point use the same `max` and window definition. A service with a different key or looser `max` can create a separate cap or permit more usage. Shared storage alone does not ensure a shared policy.

10. **Step-up time validation still omits `exp` and issuance consistency checks (§6.2).** `iat` and `auth_time` must not be in the future, and `exp > iat`, but the document does not require `auth_time ≤ iat` (within skew), nor define the relation between `exp` and current time beyond “expired.” An issuer can create a token whose strong-auth timestamp is later than issuance, or whose claims are inconsistent. Require coherent claim ordering and explicit expiry/skew checks.

11. **The one-time confirmation set is underspecified at the API boundary (§§6.3–6.5).** `confirmed` is described as IDs “presented,” while the decorator re-runs with a capability and a list of IDs. The document does not define whether the gate only accepts IDs derived from that capability and action, or whether arbitrary caller-supplied IDs can be consumed. The confirmation ID is HMAC-derived, but the key/verification and validation flow for the presented ID must be explicit, with consumption tied to the exact token, action, and confirmation decision.

12. **No bounds on capability claim collections or work factors beyond total token size (§6.2).** An 8 KB token cap helps, but there are no limits on tools, resources, budget entries, or nested values. A validly signed oversized or deeply nested payload from a compromised issuer can consume excess parsing and decision time. Set per-claim count/depth/string limits and reject oversized collections.

13. **Missing and malformed budget usage behavior is not fully defined (§§6.3, 6.5).** The gate says `usage + this call` must fit, but does not specify how absent, stale, negative, non-finite, or corrupted usage values are handled. Redis errors block, but malformed values and incompatible policy updates need an explicit fail-closed rule.

### Low

14. **“One JSON line per decision” does not guarantee durable audit evidence (§6.6).** Logging through stdlib `logging` provides no delivery, tamper resistance, or retention guarantee. A production financial deployment needs a defined path to protected, monitored audit storage; otherwise “every path logs” only means an attempted local log call.

## Previous findings

1. Capability minting authority not constrained to trusted auth code — **partly fixed**. Duties and mitigations are clearer, but remain unenforced.
2. Cross-login salami defense absent in default deployment — **partly fixed**. Redis provides shared state when configured; the default remains process-local and the guarantee is now qualified.
3. Backend verification does not enforce cumulative budgets — **partly fixed**. It can do so with a shared store, but the example and policy consistency remain integrator-dependent.
4. Step-up/confirmation not bound to approved action or single-use — **partly fixed**. `act` and atomic consumption address the main gap; reissuance and exact digest semantics remain.
5. Bindings/resource checks lack schemas and canonicalization — **partly fixed**. Argument binding and strict strings are specified, but action digest canonicalization is incomplete.
6. Session binding depends on caller-supplied session ID — **partly fixed**. §6.9 assigns trusted middleware and entropy requirements; correctness is still an integrator duty.
7. Step-up freshness validation unspecified — **partly fixed**. Numeric integer and future checks are added; coherent claim ordering remains underspecified.
8. Token parsing/key rotation incomplete — **partly fixed**. Strict parsing, key lengths, rotation, audience, and service keys are added; resource bounds and some validation details remain.
9. Budget accounting semantics underspecified — **partly fixed**. Argument types are validated, but accounting units and consistency are not defined.
10. Step-up/confirmation challenges uncharged and unreserved — **fixed** as a budget bypass finding: the revised design charges on allow and tells the app to rate-limit challenges. Challenge abuse remains operationally relevant, not a bypass of the stated budget cap.
11. `decide()` hides essential inputs/trust boundaries — **partly fixed**. Inputs are explicit, though caller wiring and predicate behavior still matter.
12. Ordinary capability replay until expiry — **fixed as a documented limitation**, not prevented. The revision now states the accepted replay window and assigns budgets as the damage cap.
13. Audit exceptional paths ambiguous — **fixed** at the decision-path specification level; durable delivery is still unspecified.

## Crypto and token review

HMAC-SHA256 with constant-time comparison is appropriate for integrity when keys are secret and strong. The revised 32-byte minimum, `kid`, `aud`, strict parsing, and per-service keys address major earlier omissions. Remaining issues are: constrain issuer access operationally; specify canonical action/confirmation encoding; validate claim ordering and resource bounds; and define how confirmation IDs are verified and consumed. `jti` remains audit-only for ordinary capabilities, as the document now explicitly accepts.

## Overclaims

- The tagline is now explicitly conditional on §6.9, which fixes the unconditional wording. The guarantee still depends on every tool path, issuer boundary, session source, policy, and shared store being wired correctly.
- “Single-use” step-up and confirmation claims are justified only if approvals cannot mint replacement tokens and Redis state cannot be lost or evicted.
- “Same `decide()`” is accurate for the pure policy core, but does not by itself ensure the backend executes the exact checked action or uses consistent shared budget policy.

## Missing v1 pieces

- A defined business accounting unit and shared policy version for each budget.
- One-time approval issuance rules and tool idempotency for side-effecting retries.
- Canonical, interoperable action encoding and a strict rule for confirmation-ID validation.
- Redis durability/eviction requirements and an explicit state-loss guarantee.
- Production audit delivery/retention requirements for financial actions.
- Explicit final-boundary integration requirements tying the checked rule and argument map to the operation actually executed.