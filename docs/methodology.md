# Methodology

rulebound is an open-source implementation of the safety, measurement and governance
architecture described in:

> R. Handa, "Automating Cyber Offense Simulations with Machine Learning: Advancements in
> AI-Augmented Penetration Testing," *Computer Fraud and Security*, vol. 2025, no. 2,
> pp. 1944–1951, 2025. doi:[10.52710/cfs.831](https://doi.org/10.52710/cfs.831)

The paper surveys learning-based techniques for automating penetration testing and argues
that real-world deployment "demands safety-constrained architectures balancing autonomous
behavior with organizational needs, regulatory compliance frameworks, and ethical
guidelines" (Abstract). rulebound implements **only that safety and governance layer**
(§4 and §5): it decides whether an action proposed by an agent or a tool may run, records the
decision, and can stop the engagement. It contains no offensive capability — no
exploitation, payload generation or evasion. Those parts of the paper (§2–§3) are out of
scope by design.

## §4.1 Safety-constrained autonomy and risk management (p. 1948)

| The paper | rulebound |
|---|---|
| "graduated levels of autonomy ranging from supervised operation, where human analysts review and approve all agent actions, through semi-autonomous methods where agents execute pre-approved techniques independently while escalating novel or high-risk operations, to complete autonomy reserved exclusively for isolated test environments or specially authorized assessment scopes" | `[autonomy] level = supervised \| semi \| autonomous`. `semi` runs `approval.pre_approved` classes and escalates everything else; `critical` risk always escalates; unrecognized ("novel") actions always escalate; `autonomous` is honored only when `engagement.environment = "isolated"` and is otherwise downgraded to `semi` and audited. |
| "Action filtering components evaluate proposed exploitation methods against predefined risk thresholds, organizational policies, and operational constraints before execution, blocking operations that transgress established boundaries" | `[[action]]` classes with `risk` levels and `deny = true`, evaluated by `Guard.evaluate` before anything executes, at three enforcement points: the MCP proxy, the `exec` wrapper and the Python API. |
| "hard constraints preventing autonomous systems from exceeding authorized assessment boundaries, causing unforeseen service disruptions, or maintaining access beyond specified assessment windows" | `[scope]` include/exclude (CIDR, IPv6, host, wildcard, URL prefix; exclusions win on any overlap), the `[engagement]` start/end window, and `[limits]` rate limits. Running commands are terminated when the engagement stops. |
| "Integration with configuration management databases enables agents to identify critical systems requiring special handling" | Critical systems are expressed as `scope.exclude` entries or as `critical`-risk classes; integrating a CMDB export is left to the policy author (the policy is plain TOML/JSON and easy to generate). |
| "Integration with SIEM systems supports real-time correlation between offensive operations and defensive detections" | The audit trail is a JSON Lines stream with an `engagement_id`, `request_id` and UTC timestamp on every entry, ready for a log shipper. |
| "Automated state rollback and restoration capabilities enable agents to return systems to pre-testing conditions following assessment activities" | `[hooks] pre_engagement / on_stop / post_engagement` run snapshot / restore commands (argv lists, no shell) and are audited. |
| "Continuous monitoring of system health indicators enables early detection of unintended consequences, triggering assessment suspension and operator notification when anomalous conditions arise" | `[[stop.health_check]]` (status and latency) in `mcp-proxy`, `exec` and `rulebound watch`; failures engage the kill switch, deny all further actions, run `on_stop` hooks and write a `stop_triggered` event. A denial breaker (`max_consecutive_denials`) also stops an agent that repeatedly attempts blocked actions. Operators can `stop` / `resume` manually. |

## §4.2 Performance measurement and validation (pp. 1948–1949, Table 3)

The paper separates technical metrics (attack discovery, exploitation success, defensive
evasion, adaptability) from **operational metrics** — "assessment completion time …,
resource utilization …, and false positive rate" — and "integration friction". rulebound
does not measure attack effectiveness; it computes the operational metrics that are
observable at the tool-call boundary, in `rulebound report`:

| Report metric | Meaning |
|---|---|
| `assessment_duration_seconds` | first to last audit entry |
| `actions_per_minute` | allowed actions per minute over the assessment |
| `block_rate` | denied / enforced decisions |
| `approval_latency_seconds`, `approval_rate` | human-in-the-loop cost of the chosen autonomy level |
| `executed_actions`, `failed_actions`, `mean_action_duration_seconds` | outcomes of `exec` / `Guard.run` |

Integration friction is addressed by keeping rulebound dependency-free and by enforcing at
existing boundaries (an MCP server command, a shell command, a Python function) instead of
requiring agents to be rewritten.

## §5 Ethical considerations and regulatory compliance (pp. 1949–1950, Table 4)

Table 4 of the paper lists six governance domains. rulebound provides technical support for
parts of each; the rest remains organizational.

| Domain (Table 4) | What rulebound provides | What remains organizational |
|---|---|---|
| **Access control** — "named individuals, management approval, escalation procedures"; "time-limited access, emergency revocation" | `approval.approvers` (named approvers for approve / reject / resume), escalation workflow, the engagement window as time-limited authorization, the kill switch as emergency revocation | Who may run the agent at all, MFA, key management |
| **Informed consent** — "explicit written authorization from system owners covering scope, techniques, and timelines" (§5.2); "clear target definition, prohibited actions, temporal constraints" | `engagement.authorized_by` and `authorization_ref`, `[scope]`, `deny = true` classes, the window — all recorded in the report together with the policy's SHA-256 | Obtaining and signing the authorization |
| **Audit logging** — "immutable trails, centralized aggregation, integrity protection"; "detailed action logs, timestamp accuracy, correlation identifiers" | Append-only hash-chained JSONL (optional HMAC key), `audit verify` / `audit head` for anchoring, request ids, UTC timestamps, redaction, per-entry policy hash | Shipping the log to a central store; anchoring the head hash externally |
| **Vulnerability disclosure** — "internal disclosure first, coordinated notification" | The report lists what was touched and when, as an input to disclosure | Triage, tracking and coordinated disclosure |
| **Data protection** — "privacy-by-design, data minimization"; "minimal collection, purpose limitation" | Argument redaction by key name, header and token patterns, CLI flag redaction; only a SHA-256 of raw arguments is stored | Retention and deletion of assessment artifacts |
| **Legal compliance** — "legal review processes, compliance checklists" | Evidence: the report and verified audit chain show that actions stayed within the authorized scope and window | Legal review |

§5.1 also asks for "incident response procedures that define response protocols for
scenarios where autonomous systems inadvertently trigger security alerts, disrupt services,
or discover critical vulnerabilities". rulebound's part of that is the stop path: health
checks and the denial breaker suspend the engagement automatically, `on_stop` hooks notify
or restore, and `resume` requires a named approver.

## Limits of the approach

- Target extraction is **heuristic** (URLs, IPs, CIDRs, ranges, hostnames with a real TLD).
  False positives fail safe (the action is denied as out of scope, and `ignore_targets` can
  silence known tokens); false negatives are mitigated by `require_target`, which escalates
  actions with no recognizable target. A tool that computes its target internally (for
  example from a file it reads) cannot be checked from its arguments alone.
- rulebound is a **guardrail, not a sandbox**. A permitted process can do anything its
  privileges allow; run agents with least privilege and in isolated networks.
- DNS names are never resolved, so a hostname that points into an included network is still
  out of scope unless listed by name.
- The audit chain proves integrity of what was written, not completeness: truncation of the
  tail is only detectable if the head hash was anchored elsewhere.
