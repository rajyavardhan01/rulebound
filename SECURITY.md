# Security policy

rulebound is a guardrail for security tooling, so reports about bypasses are taken seriously:
for example, an action that reaches an out-of-scope target, an audit-chain forgery, a way to
skip approval, or a proxy behaviour that lets a blocked tool call reach the server.

## Reporting a vulnerability

Please report privately through GitHub Security Advisories: open the
[Security tab](https://github.com/rajyavardhan01/rulebound/security) of this repository and
choose **Report a vulnerability** (direct link:
<https://github.com/rajyavardhan01/rulebound/security/advisories/new>). Do not open a public
issue for security problems.

Include the rulebound version, the policy (redacted as needed), the tool call or command line,
and what you expected to happen. You can expect an acknowledgement within 7 days. Fixes are
released as patch versions and credited in the changelog unless you prefer otherwise.

## Scope

In scope: scope or window bypasses, approval bypasses, audit-log tampering that `audit verify`
does not detect, kill-switch failures, and MCP proxy behaviour that forwards a blocked call.
Out of scope: targets that rulebound's documented heuristics cannot recognise (see
`docs/methodology.md`); those are welcome as regular issues.

## Supported versions

Only the latest release receives security fixes during the 0.x series.
