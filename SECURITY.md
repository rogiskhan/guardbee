# Security policy

guardbee is a security library, so a bypass is the most valuable bug you can find.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for security problems.**

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** (GitHub private vulnerability reporting; maintainers: it must be enabled in the repository settings when the repo goes public). Include:

- what you did (code, tokens or tool calls; a failing test in the style of `tests/attacks/` is ideal);
- what you expected guardbee to do, according to [THREAT_MODEL.md](THREAT_MODEL.md);
- what happened instead.

We aim to acknowledge reports within a few days and to agree on a disclosure date with you. Reporters are credited in the advisory unless they prefer otherwise.

## In scope

- Any way to get a guarded tool to run with arguments, tools, resources or amounts the capability doesn't allow.
- Token forgery, parsing differences, or any fail-open path.
- Reusing step-up approvals or confirmations.
- Budget bypasses with a correctly configured store.

## Out of scope

- The limits listed as accepted or out of scope in [THREAT_MODEL.md](THREAT_MODEL.md), unless the document understates them.
- Integrations that skip the [integrator duties](THREAT_MODEL.md#integrator-duties).

## Supported versions

guardbee is pre-alpha. Only the latest release receives security fixes.
