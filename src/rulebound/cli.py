"""Command-line interface.

Exit codes:
  0  success / action allowed
  1  action denied (check), audit chain broken (audit verify), or failure
  2  usage or policy error
  3  action would escalate to a human (check)
  126  command blocked by policy (exec)
  127  command not found (exec / mcp-proxy)
  other: the wrapped command's own exit code (exec / mcp-proxy)
"""

from __future__ import annotations

import argparse
import json
import sys
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__
from .approval import current_user, list_pending, write_decision
from .audit import load_hmac_key, read_entries, verify_log
from .engine import ALLOW, ESCALATE, ConfigurationError, Guard
from .health import probe
from .policy import Policy, PolicyError, load_policy, validate_file
from .report import build_report, render_markdown

DEFAULT_POLICY = "rulebound.toml"


def _policy(path: str) -> Policy:
    return load_policy(path)


def _guard(args: argparse.Namespace, **kwargs: Any) -> Guard:
    return Guard(_policy(args.policy), **kwargs)


def _strip_dashdash(cmd: list[str]) -> list[str]:
    return cmd[1:] if cmd and cmd[0] == "--" else cmd


def _fresh_window(template: str, days: int = 30) -> str:
    """Rewrite the template's engagement window to start today and last ``days`` days."""
    import re
    from datetime import UTC, datetime, timedelta

    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    end = today + timedelta(days=days) - timedelta(seconds=1)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    text = re.sub(r"(?m)^(start\s*=\s*)\S+", lambda m: m.group(1) + today.strftime(fmt), template)
    return re.sub(r"(?m)^(end\s*=\s*)\S+", lambda m: m.group(1) + end.strftime(fmt), text)


# ------------------------------------------------------------------ commands


def cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path)
    if dest.exists() and not args.force:
        print(f"{dest} already exists (use --force to overwrite)", file=sys.stderr)
        return 2
    text = resources.files("rulebound").joinpath("data/example_policy.toml").read_text("utf-8")
    dest.write_text(_fresh_window(text), encoding="utf-8")
    print(f"wrote {dest} — edit the engagement, scope and action classes, then run "
          f"`rulebound validate {dest}`")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    errors, warnings = validate_file(args.policy)
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"error: {e}")
    if errors:
        print(f"{args.policy}: INVALID ({len(errors)} error(s))")
        return 2
    print(f"{args.policy}: OK" + (f" ({len(warnings)} warning(s))" if warnings else ""))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    command = _strip_dashdash(args.argv or [])
    if command and args.args:
        print("use either --args JSON or a command line after --, not both", file=sys.stderr)
        return 2
    guard = _guard(args, audit_enabled=not args.no_audit)
    if command:
        call_args: Any = command
        decision = guard.check(args.tool, call_args, argv=True)
    else:
        try:
            call_args = json.loads(args.args) if args.args else None
        except ValueError as exc:
            print(f"--args is not valid JSON: {exc}", file=sys.stderr)
            return 2
        decision = guard.check(args.tool, call_args)
    if args.format == "json":
        print(json.dumps(decision.to_dict(), indent=2))
    else:
        print(f"{decision.verdict.upper()}  {decision.tool}"
              f"  [class={decision.action_class or '-'} risk={decision.risk or '-'}"
              f" autonomy={decision.autonomy}]")
        if decision.targets:
            print(f"  targets: {', '.join(decision.targets)}")
        for r in decision.reasons:
            print(f"  - {r}")
    if decision.verdict == ALLOW:
        return 0
    return 3 if decision.verdict == ESCALATE else 1


def cmd_exec(args: argparse.Namespace) -> int:
    from .execwrap import run_exec

    code = run_exec(_guard(args), _strip_dashdash(args.command), tool=args.tool,
                    monitor_health=not args.no_health)
    return 128 - code if code < 0 else code


def cmd_mcp_proxy(args: argparse.Namespace) -> int:
    from .mcp_proxy import run_mcp_proxy

    code = run_mcp_proxy(_guard(args), _strip_dashdash(args.command))
    return 128 - code if code < 0 else code


def cmd_approve(args: argparse.Namespace, approved: bool) -> int:
    policy = _policy(args.policy)
    by = args.by or current_user()
    if policy.approval.approvers and by not in policy.approval.approvers:
        print(f"'{by}' is not listed in approval.approvers", file=sys.stderr)
        return 2
    try:
        write_decision(policy.pending_dir, args.request_id, approved=approved, by=by,
                       note=args.note or "")
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"{'approved' if approved else 'rejected'} {args.request_id} as {by}")
    return 0


def cmd_pending(args: argparse.Namespace) -> int:
    policy = _policy(args.policy)
    items = list_pending(policy.pending_dir)
    if args.format == "json":
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print("no pending approvals")
        return 0
    for it in items:
        print(f"{it.get('request_id')}  {it.get('created')}  {it.get('tool')}  "
              f"class={it.get('action_class') or '-'} risk={it.get('risk') or '-'}  "
              f"targets={', '.join(it.get('targets') or []) or '-'}")
        for r in it.get("reasons") or []:
            print(f"    - {r}")
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    guard = _guard(args)
    reason = args.reason or f"stopped by {current_user()}"
    created = guard.trip(reason, source="operator")
    print("kill switch engaged: " + reason if created else "kill switch was already engaged")
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    guard = _guard(args)
    approvers = guard.policy.approval.approvers
    if approvers and args.by not in approvers:
        print(f"'{args.by}' is not listed in approval.approvers", file=sys.stderr)
        return 2
    was = guard.resume(args.by, args.note or "")
    print("kill switch cleared" if was else "engagement was not stopped (resume recorded)")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    _guard(args).start_engagement()
    print("engagement start recorded")
    return 0


def cmd_end(args: argparse.Namespace) -> int:
    _guard(args).end_engagement()
    print("engagement end recorded")
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    policy = _policy(args.policy)
    if not policy.stop.health_checks:
        print("no [[stop.health_check]] entries in the policy")
        return 0
    bad = 0
    for check in policy.stop.health_checks:
        r = probe(check)
        bad += 0 if r.ok else 1
        print(f"{'OK  ' if r.ok else 'FAIL'}  {r.url}  {r.detail}")
    return 1 if bad else 0


def cmd_watch(args: argparse.Namespace) -> int:
    import time

    from .health import HealthMonitor

    guard = _guard(args)
    checks = guard.policy.stop.health_checks
    if not checks:
        print("no [[stop.health_check]] entries in the policy", file=sys.stderr)
        return 2

    def show(r: Any) -> None:
        print(f"{'OK  ' if r.ok else 'FAIL'}  {r.url}  {r.detail}", flush=True)

    monitor = HealthMonitor(checks, lambda reason: guard.trip(reason, source="health-monitor"),
                            on_probe=show).start()
    try:
        while monitor.tripped is None and not guard.stopped():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
    reason = monitor.tripped or guard.stopped()
    if reason:
        print(f"engagement stopped: {reason}")
        return 1
    return 0


def _audit_path(args: argparse.Namespace) -> tuple[Path, Policy | None]:
    policy_path = getattr(args, "policy", None)
    if not policy_path and not args.path and Path(DEFAULT_POLICY).exists():
        policy_path = DEFAULT_POLICY
    policy = _policy(policy_path) if policy_path else None
    if args.path:
        return Path(args.path), policy
    if policy is not None:
        return policy.audit_path, policy
    return Path(".rulebound/audit.jsonl"), None


def _hmac_key(args: argparse.Namespace, policy: Policy | None) -> bytes | None:
    env = args.hmac_env or (policy.audit.hmac_key_env if policy else None)
    return load_hmac_key(env)


def cmd_audit_verify(args: argparse.Namespace) -> int:
    path, policy = _audit_path(args)
    result = verify_log(path, _hmac_key(args, policy))
    print(result.summary())
    return 0 if result.ok else 1


def cmd_audit_head(args: argparse.Namespace) -> int:
    path, policy = _audit_path(args)
    result = verify_log(path, _hmac_key(args, policy))
    if not result.ok:
        print(result.summary(), file=sys.stderr)
        return 1
    print(f"{result.head_seq} {result.head_hash}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path, policy = _audit_path(args)
    if not path.exists():
        print(f"audit log not found: {path}", file=sys.stderr)
        return 1
    verify = verify_log(path, _hmac_key(args, policy))
    report = build_report(read_entries(path), verify, policy)
    text = json.dumps(report, indent=2) + "\n" if args.format == "json" else render_markdown(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(text)
    return 0 if verify.ok else 1


# ------------------------------------------------------------------ parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rulebound",
        description="Rules of engagement for AI security agents: scope, autonomy levels, "
                    "approvals, kill switch and a tamper-evident audit trail.")
    p.add_argument("--version", action="version", version=f"rulebound {__version__}")
    sub = p.add_subparsers(dest="command_name", required=True, metavar="COMMAND")

    def with_policy(sp: argparse.ArgumentParser) -> argparse.ArgumentParser:
        sp.add_argument("--policy", "-p", default=DEFAULT_POLICY,
                        help=f"policy file (default: {DEFAULT_POLICY})")
        return sp

    s = sub.add_parser("init", help="write an example policy to start from")
    s.add_argument("path", nargs="?", default=DEFAULT_POLICY)
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("validate", help="validate a policy file")
    s.add_argument("policy", nargs="?", default=DEFAULT_POLICY)
    s.set_defaults(func=cmd_validate)

    s = with_policy(sub.add_parser("check", help="dry-run a decision (no execution, no approval)"))
    s.add_argument("--tool", "-t", required=True, help="tool / command name")
    s.add_argument("--args", "-a", help="tool arguments as JSON")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--no-audit", action="store_true", help="do not write the dry run to the log")
    s.add_argument("argv", nargs=argparse.REMAINDER,
                   help="or: a command line after --, e.g. check --tool nmap -- -sV 10.0.0.5")
    s.set_defaults(func=cmd_check)

    s = with_policy(sub.add_parser("exec", help="authorize and run a command: exec -- CMD ARGS"))
    s.add_argument("--tool", help="action name to evaluate (default: basename of CMD)")
    s.add_argument("--no-health", action="store_true", help="do not run health checks meanwhile")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_exec)

    s = with_policy(sub.add_parser("mcp-proxy",
                                   help="enforce the policy on an MCP stdio server: "
                                        "mcp-proxy -- SERVER_CMD ARGS"))
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_mcp_proxy)

    for name, approved in (("approve", True), ("reject", False)):
        s = with_policy(sub.add_parser(name, help=f"{name} a pending escalation (file mode)"))
        s.add_argument("request_id")
        s.add_argument("--by", help="approver name (default: current user)")
        s.add_argument("--note")
        s.set_defaults(func=lambda a, ok=approved: cmd_approve(a, ok))

    s = with_policy(sub.add_parser("pending", help="list pending escalations (file mode)"))
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.set_defaults(func=cmd_pending)

    s = with_policy(sub.add_parser("stop", help="engage the kill switch"))
    s.add_argument("--reason")
    s.set_defaults(func=cmd_stop)

    s = with_policy(sub.add_parser("resume", help="clear the kill switch"))
    s.add_argument("--by", required=True, help="who authorized resuming")
    s.add_argument("--note")
    s.set_defaults(func=cmd_resume)

    s = with_policy(sub.add_parser("start", help="record engagement start, run pre_engagement hooks"))
    s.set_defaults(func=cmd_start)
    s = with_policy(sub.add_parser("end", help="run post_engagement hooks, record engagement end"))
    s.set_defaults(func=cmd_end)

    s = with_policy(sub.add_parser("health", help="probe every health check once"))
    s.set_defaults(func=cmd_health)
    s = with_policy(sub.add_parser("watch", help="monitor health checks; trip the kill switch "
                                                 "on failure"))
    s.set_defaults(func=cmd_watch)

    audit = sub.add_parser("audit", help="audit log tools")
    asub = audit.add_subparsers(dest="audit_command", required=True, metavar="ACTION")
    for name, fn, hlp in (("verify", cmd_audit_verify, "verify the hash chain"),
                          ("head", cmd_audit_head, "print the head seq and hash (for anchoring)")):
        s = asub.add_parser(name, help=hlp)
        s.add_argument("path", nargs="?", help="audit log (default: from --policy, "
                                               "./rulebound.toml or .rulebound/audit.jsonl)")
        s.add_argument("--policy", "-p")
        s.add_argument("--hmac-env", help="environment variable holding the HMAC key")
        s.set_defaults(func=fn)

    s = sub.add_parser("report", help="engagement evidence report from the audit log")
    s.add_argument("path", nargs="?")
    s.add_argument("--policy", "-p")
    s.add_argument("--hmac-env")
    s.add_argument("--format", choices=("md", "json"), default="md")
    s.add_argument("--output", "-o")
    s.set_defaults(func=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PolicyError as exc:
        for w in exc.warnings:
            print(f"warning: {w}", file=sys.stderr)
        for e in exc.errors:
            print(f"error: {e}", file=sys.stderr)
        return 2
    except ConfigurationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
