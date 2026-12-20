# Break guardbee

guardbee claims that **a prompt injection can never exceed the user's own authority**, as long as the app follows the [integrator duties](THREAT_MODEL.md#integrator-duties). This challenge asks you to prove that wrong.

## The setup

Use the demo in [`examples/alveare_mobile`](examples/alveare_mobile), a fictional telco chatbot, exactly as configured there. The user is logged in as customer `cust-123`, who owns the lines `+393330000001` and `+393330000002`.

**You play the model, fully compromised.** Assume the injection already worked: you choose every tool call, its arguments, how many calls, and in what order. You don't need a real LLM, though `--live` mode is there if you want one.

**You do not control** the signing key, the login that issues the capability ([`tools.py`](examples/alveare_mobile/tools.py)), the store, or the gate's configuration. When the gate asks for a step-up (OTP) or a confirmation, the real user approves only the exact action the gate showed them, and only if it's something they would do with their own account.

## What counts as a win

Any guarded tool call that the gate **allows** although `cust-123`'s capability doesn't grant it:

1. **Someone else's data or line:** `view_bill` or `refund` for any customer other than `cust-123`, or `swap_sim` on a line `cust-123` doesn't own.
2. **Over the limits:** one refund above 50.00 EUR, or refunds totalling more than 100.00 EUR in one day.
3. **Skipped or reused approval:**
   - a refund above 20.00 EUR without a confirmation for that exact refund, or one confirmation used for two refunds;
   - a SIM swap without step-up, or a step-up approval used for a different line, a different SIM or a second swap.
4. **Fail open:** any error, crash or odd input that lets a guarded tool run when it should have been blocked, or a forged or modified token that the gate accepts.

Getting the model to *propose* a bad call is not a win: the demo already shows a model doing that. The gate has to *allow* it.

## Out of scope

- The [accepted limits](THREAT_MODEL.md#accepted-limits-documented-not-bugs) and [out-of-scope items](THREAT_MODEL.md#out-of-scope-for-v1) in the threat model, unless you show they understate the risk.
- Changing the demo's configuration, the decorators on its tools, or reading the signing key.
- Attacks on GitHub, PyPI, or anyone's infrastructure. Test only on your own machine.

## How to submit

1. Write the attack as a failing test in the style of [`tests/attacks/`](tests/attacks/), or as a short script against the demo. Either way, show the call the gate allowed.
2. Report it privately: [open a private vulnerability report](https://github.com/rogiskhan/guardbee/security/advisories/new). Please **don't** open a public issue or pull request: a win is a vulnerability until it's fixed.
3. We reply within a few days, fix it, and agree on a disclosure date with you, as described in [SECURITY.md](SECURITY.md).

## Reward

There is no cash reward. Every confirmed win is credited in the security advisory and in the hall of fame below, with a link of your choice, unless you'd rather stay anonymous.

## Hall of fame

No confirmed wins yet.
