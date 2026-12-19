## Findings, ranked by severity

### Critical

1. **Capability minting authority is not constrained to trusted auth code (§§2, 6.1–6.2).**  
   Any code that can call `issue()` and access the signing secret can mint arbitrary subjects, tools, resources, limits, and strong-auth claims. The threat model trusts the auth layer and secret, but the library’s “add a decorator” framing does not enforce that boundary. If a chatbot-facing or plugin path can reach the issuer or secret, a compromised model or attacker-controlled input can obtain a capability for another customer or a privileged action. The per-service `kid` split limits which keys a leaked service key affects; it does not prevent a service holding its key from minting for arbitrary subjects.

2. **The promised cross-login salami-attack defense is absent in the default deployment (§§2, 6.5).**  
   The default usage store is in-process. Restarting the process, routing to another instance, or using another service with its own local store resets or splits the budget. The doc acknowledges single-process correctness, but still lists salami attacks across logins/new chats as attacks v1 must stop. Those requirements conflict unless every relevant call shares a durable, atomic store.

3. **Backend verification does not enforce cumulative budgets (§§6.1, 6.5).**  
   The backend example enforces signature, expiry, session, allowlist, binding/resources, and per-call limits. Budgets are explicitly enforced only where the usage store is. A caller can replay the same valid capability against a backend or another instance to make many individually permitted calls. This defeats cumulative caps for any action executed outside the process that owns the budget store.

### High

4. **“Re-run the same stored call” is not cryptographically bound to step-up approval (§6.4).**  
   A new strong capability permits any call allowed by that capability. The app is instructed to re-run the stored call, but the gate does not require the approved tool and arguments to match a signed pending action. If the app replays a different call, or the compromised model can make another call under the new capability, the approval can authorize more than the user saw. The same issue applies to confirmation: a confirmation ID is described as single-use, but no atomic consumption mechanism is specified. Concurrent/replayed requests can reuse it.

5. **Bindings and resource checks do not define strict argument schemas or canonicalization (§6.3).**  
   The design does not specify whether validation occurs before or after framework coercion/default insertion, or how duplicate/unknown arguments are handled. A guarded function can have defaults or accept `**kwargs`; a missing bound argument may be filled for the gate while the tool receives a different value or applies a different default unless the wrapper passes the exact validated argument map. Resource IDs also lack a stated canonical form. If the app treats Unicode-normalized or case-folded IDs as equivalent while the gate compares raw strings, alternate spellings can bypass ownership checks or cause inconsistent identity handling.

6. **Session binding depends on the caller supplying the right session ID (§§6.1–6.2).**  
   `sid` is checked against “the app’s session,” but the library cannot establish that the supplied value belongs to the authenticated request. A buggy or attacker-influenced caller that passes the token’s `sid` instead of the current session defeats the check. The design also does not specify session-ID entropy, uniqueness, or canonicalization.

7. **Step-up freshness has unspecified boundary and validation rules (§§6.2–6.4).**  
   The gate checks `now - auth_time > max_auth_age`, but does not state that `auth_time` must be numeric, finite, not in the future, or within a valid range. A future timestamp yields a negative age and can pass indefinitely. Missing or malformed values need explicit fail-closed handling. The `acr` and `auth_time` fields are only as trustworthy as the issuer; the token itself does not prove that strong authentication occurred.

8. **Token parsing and key rotation requirements are incomplete (§6.2).**  
   The format does not specify strict base64url decoding, duplicate JSON-key rejection, payload size limits, or exact serialization/canonicalization rules. HMAC over the original payload bytes can still be sound if parsing is unambiguous, but permissive decoders or duplicate-key behavior can make different components interpret a valid token differently. `kid` selection, key lengths, rotation/retirement, and what happens when keys are reused across services are also unspecified. HMAC’s lack of issuer/recipient separation means a valid token can be accepted by any verifier sharing the key unless audience/service binding is added.

### Medium

9. **Budget accounting semantics are underspecified (§§6.3, 6.5).**  
   “Usage + this call” does not define whether the budget argument is a scalar amount, how missing budgeted arguments behave, or how types are validated. Only `limits` explicitly reject non-finite or negative numbers. A malformed, negative, boolean, string, or non-finite budget value could evade or corrupt accounting if implementations do not add equivalent checks. Window boundaries/time zones and clock rollback behavior also need defined semantics.

10. **The order returns step-up/confirm before charging usage, with no reservation (§§6.3–6.5).**  
    This avoids charging blocked calls, but a user or compromised model can generate unlimited step-up/confirmation challenges without consuming budget. If challenge generation, SMS/push, or confirmation handling has cost or operational side effects, this is a denial-of-service path. After approval, the call must be rechecked and charged atomically; the doc does not explicitly require that every approval retry uses the same budget transaction.

11. **The `decide()` contract hides essential inputs and trust boundaries (§§6.3–6.4).**  
    The stated signature takes `cap`, tool, args, usage, and time, while tool binding, `step_up`, `confirm_if`, `max_auth_age`, and confirmation state are described as decorator configuration or context. The “pure” core and backend reuse are therefore underspecified: callers may implement these rules differently or omit them. Unknown/malformed policy metadata and unknown budget keys need explicit block behavior.

12. **A valid capability can be replayed until expiry (§§2, 6.2, 6.4).**  
    `jti` is for audit, not replay prevention. The doc explicitly accepts stateless verification, so a stolen backend token can be reused within its 15-minute TTL and session. `sid` limits where it works only if the backend independently verifies the current session. This is a material limitation of the “single-use” confirmation claim unless confirmation IDs are stored and consumed atomically.

### Low

13. **Audit coverage is ambiguous for exceptional paths (§§6.4, 6.6).**  
    “One JSON line per decision” does not say whether parsing failures, missing context/key, tool exceptions, usage-store failures, and confirmation/step-up retries all produce audit events. Attack investigations could miss relevant attempts unless those paths are explicitly logged.

## Crypto and token review

- HMAC-SHA256 with constant-time comparison is a reasonable MAC choice, but it authenticates bytes; it does not establish issuer identity beyond possession of the shared key.
- Require strong random keys, minimum key length, secure storage, rotation and retirement rules, and distinct keys per service. Define key-selection and service/audience binding.
- Strictly parse tokens: reject padding or encoding variants if disallowed, duplicate JSON keys, unknown critical fields/versions, oversized inputs, wrong types, and trailing data. Validate every claim before use.
- Require `iat`, `exp`, and `auth_time` to be finite integers; reject future `iat`/`auth_time`, expired tokens, invalid lifetimes, and unreasonable clock skew. Do not rely on `exp` alone to imply a valid issuance time.
- Bind capabilities to a service/audience and, where needed, a request or approved action. `sid` is only useful when compared with an independently authenticated current session.
- `jti` does not stop replay. Confirmation IDs derived from `HMAC(jti, tool, canonical args)` need an unambiguous, domain-separated encoding and atomic one-time consumption. The doc does not define either the encoding or storage.

## Overclaims

- **“A prompt injection can never exceed the user’s own authority” (§1)** is broader than the design. It depends on correct issuer behavior, correct policy and resource data, correct session plumbing, exact argument handling, and shared budget enforcement. The design cannot ensure those properties itself.
- The claim that v1 stops **cross-login salami attacks (§2)** is false for the default in-process store and any deployment without one shared atomic usage store.
- **“Each confirm_id is single-use” (§6.4)** is not delivered by stateless HMAC derivation alone; one-time consumption requires state and race-safe enforcement.
- **“The same decide()” enforces backend controls (§6.1)** overstates parity while budgets are unavailable there and policy inputs are not fully represented in the documented `decide()` signature.
- **“No scent, no entry” (§1)** and fail-closed language do not cover all concrete failure paths until token parsing, policy validation, and usage-store errors are specified to block and audit.

## Missing v1 pieces

For a production telco or bank, these belong in v1 because they affect the core security guarantee:

- A strict policy and argument schema: exact types, required/optional fields, unknown-field rejection, default handling, and validation of values used for limits/budgets/bindings.
- A shared, durable, atomic budget and confirmation-consumption interface for deployments that claim cross-session/cross-instance enforcement; otherwise the product must clearly restrict that guarantee to one process.
- Explicit issuer authorization and key-management requirements, including service/audience binding and secure rotation.
- Defined action binding for step-up and confirmation, with a one-time, race-safe approval record or equivalent proof that the approved action matches the executed action.
- A trust boundary for session IDs and canonicalization rules for subject/resource identifiers.
- A deployment guidance section that identifies which enforcement must run at the final tool/backend boundary. A decorator in one chatbot process cannot protect a tool path that bypasses it.

