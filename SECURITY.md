# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.
Report it privately through GitHub's private vulnerability reporting
(Security tab -> "Report a vulnerability") on this repository if it is
enabled, or contact the maintainer via the GitHub profile. Never send
real secrets, credentials, or personal data in a report; use synthetic
values in any reproduction.

Include: the affected component, the invariant that breaks, a minimal
reproduction (a failing test is ideal), and impact. This is a personal
challenge project with no security SLA; reports get a best-effort
acknowledgement, a fix or a reasoned wont-fix, and credit if you want it.

## Scope

In scope: normalisation collisions, claim/reservation races or bypasses,
and enumeration/privacy leaks (especially email existence), and anything in
`prototype/` that crashes on adversarial input instead of rejecting it.

Out of scope / stated boundary: the prototypes are single-process logic
models, not deployed services. They contain **no caller authentication
or authorisation layer** — a production deployment must authenticate
the caller and authorise every operation (per sender / account owner /
edge node) before invoking this logic, and must not expose privileged
operations (claim, reserve, reservation confirmation, release) to
unauthenticated callers, and must not expose the internal
`check_available`/`reserve` answers for email (existence enumeration;
only `public_check` is safe at the API edge). Missing TLS
termination, real store hardening and production key management
are documented design concerns, not vulnerabilities in this code.
See `OPTION1-uniqueness.md` for the stated boundaries.

## Supported versions

`main` only. Fixes land on `dev` first, then release to `main`;
security fixes may hotfix `main` directly with a regression test.
