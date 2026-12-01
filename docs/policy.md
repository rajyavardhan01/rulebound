# Policy reference

A policy describes one engagement's rules of engagement. TOML is the native format
(`tomllib`, no dependencies); `.json` files are accepted too, and `.yaml`/`.yml` when
PyYAML is installed (`pip install 'rulebound[yaml]'`).

`rulebound init` writes a commented starting point; `rulebound validate POLICY` reports
every error with its path (for example `action[2].risk: must be one of low, medium, high,
critical`) plus warnings for unknown keys and risky settings.

Relative paths (audit log, kill switch, pending approvals) are resolved **relative to the
directory that contains the policy file**, so every process that uses the same policy
shares the same state no matter where it was started.

## `[engagement]` — what was authorized, by whom, and when

| Key | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | — (required) | Engagement identifier, written to every audit entry. |
| `name` | string | `""` | Human-readable name (report title). |
| `owner` | string | `""` | Team or person running the engagement. |
| `authorized_by` | string | `""` | Who authorized the testing (warning if empty). |
| `authorization_ref` | string | `""` | Ticket / signed authorization letter id. |
| `start`, `end` | ISO-8601 timestamp **with offset** (TOML datetime or string) | unset | Actions outside the window are denied. Missing → warning. |
| `environment` | `isolated` \| `staging` \| `production` | `staging` | Only `isolated` allows `autonomy.level = "autonomous"`. |

## `[scope]` — what may be touched

| Key | Type | Default | Meaning |
|---|---|---|---|
| `include` | list of entries | `[]` | Everything an action may target. |
| `exclude` | list of entries | `[]` | Never touched. **Exclusions always win.** |
| `require_target` | bool | `true` | An action whose arguments contain no recognizable target escalates to a human. |
| `ignore_targets` | list of globs | `[]` | Tokens that look like hosts but are not (e.g. `"self.*"`), ignored by scope checks. |

Entry syntax:

| Entry | Example | Include semantics | Exclude semantics |
|---|---|---|---|
| CIDR / IP | `10.20.0.0/16`, `2001:db8::/48`, `10.20.5.10` | IPs inside; network or range targets must be **wholly contained** | any **overlap** excludes (scanning `10.20.5.0/24` touches `10.20.5.10`) |
| Host | `app.example.com`, `lab.example.org:8443` | exact host (and port, if given) | same |
| Wildcard | `*.staging.example.com` | any subdomain at any depth — **not** the apex | same; a wildcard target overlapping an excluded host is excluded |
| URL prefix | `https://app.example.com/api/` | same scheme + host + port and a path under the prefix | URLs under the prefix |

Notes:
- Hostnames are **never resolved**. A hostname target is only in scope if listed by name or
  wildcard, even if it would resolve into an included network.
- A URL prefix does not put the whole host in scope: `nmap app.example.com` does not match
  `https://app.example.com/api/`.
- Default ports are applied per scheme (`https` → 443, `http` → 80, `ssh` → 22, …).

## `[autonomy]` — graduated autonomy

| `level` | Behaviour |
|---|---|
| `supervised` (default) | Every action that passes the deny checks escalates to a human. |
| `semi` | Actions in `approval.pre_approved` classes run; everything else escalates. `critical` risk always escalates. |
| `autonomous` | Everything that passes the deny checks runs — **only when `engagement.environment = "isolated"`**; otherwise it is downgraded to `semi` (validation warning + `autonomy_downgraded` audit event). Unknown actions still escalate. |

## `[[action]]` — action classes

Each tool / command name is classified by the **first** class whose `match` glob matches
(case-insensitive `fnmatch`, e.g. `exploit_*`, `zap*`).

| Key | Type | Default | Meaning |
|---|---|---|---|
| `name` | string | — (required, unique) | Class name used by `pre_approved` and reports. |
| `match` | list of globs | — (required) | Tool or command names. For `rulebound exec` the name is `basename(argv[0])` unless `--tool` is given; for MCP it is the tool name. |
| `risk` | `low` \| `medium` \| `high` \| `critical` | `medium` | `critical` always needs approval below full autonomy. |
| `deny` | bool | `false` | Prohibited: denied even with approval. |
| `max_per_minute` | int | unset | Per-class rate limit. |
| `description` | string | `""` | Free text. |

A tool that matches no class is **unrecognized** and always escalates (rulebound never
auto-runs an unknown action).

## `[approval]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `mode` | `tty` \| `file` \| `deny` | `tty` | How escalations are resolved. `tty` prompts on `/dev/tty` (works under MCP stdio); no terminal → rejected. `file` writes `pending_dir/<id>.json` and waits for `rulebound approve <id>` / `reject <id>`. `deny` rejects every escalation (unattended runs). |
| `pre_approved` | list of class names | `[]` | Classes that run without approval in `semi` autonomy. |
| `timeout_seconds` | number | `300` | Unanswered escalations are rejected. |
| `approvers` | list of names | `[]` | If set, only these names may approve, reject or resume. |
| `pending_dir` | path | `.rulebound/pending` | File-mode request directory. |

## `[limits]`

| Key | Default | Meaning |
|---|---|---|
| `max_actions_per_minute` | `60` | Allowed actions across all classes in any 60 s window. |
| `max_consecutive_denials` | `20` | After this many denials in a row the kill switch is engaged (a misbehaving agent stops itself). |

Both limits are restored from the audit log when a new process starts, so they also hold
across short-lived `rulebound exec` invocations.

## `[stop]` — kill switch and health checks

| Key | Default | Meaning |
|---|---|---|
| `kill_switch_file` | `.rulebound/STOP` | While this file exists every action is denied. Created by `rulebound stop`, the denial breaker or a failing health check; removed by `rulebound resume --by NAME`. |
| `[[stop.health_check]]` | none | `url` (http/https), `interval_seconds` (15), `timeout_seconds` (5), `max_latency_ms` (unset), `max_failures` (3). A slow response counts as a failure; `max_failures` consecutive failures engage the kill switch and run `on_stop` hooks. Checks run inside `mcp-proxy`, during `exec`, and in `rulebound watch`. |

## `[hooks]`

`pre_engagement`, `on_stop`, `post_engagement`: lists of **argv lists**, executed without a
shell from the policy directory (`timeout_seconds`, default 300). `on_stop` runs once, in the
process that engaged the kill switch — use it to restore snapshots or notify operators.
Results are audited.

## `[audit]`

| Key | Default | Meaning |
|---|---|---|
| `path` | `.rulebound/audit.jsonl` | Hash-chained JSON Lines log. |
| `redact_keys` | password, passwd, token, secret, api_key, apikey, authorization, cookie, private_key | Keys whose values are replaced with `[REDACTED]` (matched on normalized names: equal / prefix / suffix). `Authorization:` / `Cookie:` header values and `Bearer` tokens inside strings, and `--password X` style CLI arguments are redacted too. The SHA-256 of the unredacted arguments is kept for correlation. |
| `hmac_key_env` | unset | Name of an environment variable holding an HMAC key. When set, entries are chained with HMAC-SHA-256 so they cannot be re-hashed without the key. |

## Decision order

Deny conditions always win over escalation. For every action:

1. engagement stopped (kill switch / breaker) → **deny**
2. outside `[start, end]` → **deny**
3. action class has `deny = true` → **deny**
4. any target excluded, not included, or unparseable → **deny**
5. collect escalation reasons: no target (with `require_target`), unrecognized action
6. rate limit exceeded → **deny**
7. any escalation reason → **escalate**
8. autonomy: `supervised` → escalate; `semi` → allow if pre-approved and not critical,
   else escalate; `autonomous` (isolated) → allow

Escalations are then resolved by the approver; a rejected or timed-out escalation is a
denial.

## Audit events

| Event | When |
|---|---|
| `decision` | every evaluation (`dry_run: true` for `rulebound check`) |
| `approval_requested`, `approval` | escalations and their outcome (approver, latency) |
| `action_result` | after `exec` / `Guard.run` (exit code, duration, termination) |
| `stop_triggered`, `resume` | kill switch engaged / cleared |
| `hook` | lifecycle hook executed |
| `engagement_start`, `engagement_end` | `rulebound start` / `end` |
| `autonomy_downgraded` | `autonomous` requested outside an isolated environment |
| `mcp_proxy_start`, `mcp_initialize`, `mcp_tools_list`, `mcp_unparseable`, `mcp_proxy_stop` | MCP proxy session |
