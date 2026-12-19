You are a senior application-security engineer doing an adversarial design review. Attached is the design doc for "guardbee", an open-source Python library that stops prompt injection from turning into harmful tool calls in customer-facing LLM chatbots, using signed capabilities and a deterministic gate.

Threat model to respect: the attacker is the authenticated chatbot user, and the LLM must be assumed fully compromised (it can emit any tool call with any arguments, any number of times).

Do the following:

1. **Break it.** List concrete attacks that would get past the design as written. For each one: the attack steps, which section of the doc it defeats, and its severity (critical / high / medium / low).
2. **Crypto and token review.** Find flaws in the token format, HMAC use, key handling, session binding, expiry, step-up (`acr` / `auth_time`) and confirmation IDs.
3. **Logic gaps in `decide()`.** Check ordering problems, fail-open paths, races in budget accounting, and edge cases in argument binding (types, missing arguments, defaults, Unicode or normalisation tricks in IDs).
4. **Overclaims.** Point out anything in the doc that promises more security than the design delivers.
5. **Missing pieces.** Name anything a production telco or bank would require that is absent, but only if it belongs in v1.

Rules:
- Be specific and cite section numbers.
- Do not suggest adding an LLM or classifier to the decision path. That is a deliberate non-goal.
- Do not restate the doc's own documented limits (§3 non-goals) as findings unless the doc understates them.
- Rank findings by severity. If a category has nothing real, say "none found".
