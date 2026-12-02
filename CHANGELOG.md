# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.4] - 2026-12-02

### Fixed

- Correct ORCID iD in the citation and Zenodo metadata.

## [0.1.3] - 2026-12-01

### Added

- Zenodo metadata (`.zenodo.json`): each release is archived with a DOI linked to the source article(s).

## [0.1.2] - 2026-12-01

### Changed

- Audit log and kill-switch files are created with mode 0600 (owner only).
- CI installs its tools from hash-pinned requirement files; GitHub Actions are pinned by commit; CodeQL scanning added.

## [0.1.1] - 2026-12-01

### Changed

- README uses absolute links, so the demo, badges and links also work on PyPI.
- Release workflow: re-running a release updates it instead of failing.
- OpenSSF Scorecard workflow uses `scorecard-action` v2.6.0.

## [0.1.0] - 2026-11-30

### Added

- End-to-end interop test against a real MCP server (`tests/interop/`, `MCP interop` workflow).
- `mcp-proxy` stops the server's whole process group on client disconnect or SIGINT/SIGTERM
  (grace period: `RULEBOUND_MCP_SHUTDOWN_GRACE`).
- `rulebound init` writes an engagement window that starts today and lasts 30 days.
- Policy files (TOML, JSON, optional YAML) describing an engagement: authorization record,
  time window, environment, scope (CIDRs, IPv6, hosts, `*.` wildcards, URL prefixes,
  exclusions), graduated autonomy (`supervised`, `semi`, `autonomous`), action classes with
  risk levels, approvals, rate limits, kill switch, health checks, hooks and audit settings.
- `rulebound validate` with path-qualified errors and warnings; `rulebound init` template.
- Decision engine with a fixed evaluation order (stop → window → prohibited class → scope →
  escalation conditions → rate limits → autonomy) and heuristic target extraction from tool
  arguments and command lines.
- Enforcement points: Python API (`Guard.check/authorize/run/wrap`), `rulebound exec`
  command wrapper, `rulebound mcp-proxy` stdio proxy for MCP servers, `rulebound check` dry run.
- Approvals on the controlling terminal or through files (`rulebound pending/approve/reject`).
- Kill switch (`stop` / `resume`), denial breaker, health monitor (`health`, `watch`) and
  lifecycle hooks (`start` / `end`, `on_stop`).
- Hash-chained JSONL audit trail with optional HMAC key, redaction, `audit verify` / `audit head`.
- `rulebound report`: Markdown/JSON engagement evidence report with operational metrics.
