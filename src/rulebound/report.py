"""Engagement evidence report built from the audit log."""

from __future__ import annotations

import statistics
from collections import Counter
from datetime import datetime
from typing import Any

from .audit import VerifyResult
from .policy import Policy

SCOPE_CODES = {"out_of_scope", "excluded", "unparseable"}


def _ts(entry: dict[str, Any]) -> datetime | None:
    try:
        return datetime.fromisoformat(str(entry.get("ts")))
    except ValueError:
        return None


def build_report(entries: list[dict[str, Any]], verify: VerifyResult | None = None,
                 policy: Policy | None = None) -> dict[str, Any]:
    decisions: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    dry_runs = 0
    escalations: list[dict[str, Any]] = []
    stops: list[dict[str, Any]] = []
    resumes: list[dict[str, Any]] = []
    hooks: list[dict[str, Any]] = []
    results: dict[str, dict[str, Any]] = {}
    engagement_ids: set[str] = set()
    starts: list[dict[str, Any]] = []
    tools_lists: list[list[str]] = []

    for e in entries:
        if e.get("engagement_id"):
            engagement_ids.add(str(e["engagement_id"]))
        ev = e.get("event")
        rid = e.get("request_id")
        if ev == "decision":
            if e.get("dry_run"):
                dry_runs += 1
                continue
            decisions[rid] = {"tool": e.get("tool"), "action_class": e.get("action_class"),
                              "risk": e.get("risk"), "targets": e.get("targets") or [],
                              "initial": e.get("verdict"), "final": e.get("verdict"),
                              "codes": list(e.get("codes") or []), "ts": e.get("ts"),
                              "reasons": e.get("reasons") or []}
            order.append(rid)
        elif ev == "approval" and rid in decisions:
            d = decisions[rid]
            d["final"] = e.get("verdict")
            d["codes"] = list(e.get("codes") or d["codes"])
            escalations.append({"request_id": rid, "tool": e.get("tool"),
                                "approved": bool(e.get("approved")), "approver": e.get("approver"),
                                "mode": e.get("mode"), "latency_seconds": e.get("latency_seconds"),
                                "note": e.get("note")})
        elif ev == "action_result" and rid:
            results[rid] = e
        elif ev == "stop_triggered":
            stops.append({"ts": e.get("ts"), "reason": e.get("reason"), "source": e.get("source")})
        elif ev == "resume":
            resumes.append({"ts": e.get("ts"), "by": e.get("approver"), "note": e.get("note")})
        elif ev == "hook":
            hooks.append({"ts": e.get("ts"), "hook": e.get("hook"), "argv": e.get("argv"),
                          "returncode": e.get("returncode"), "error": e.get("error")})
        elif ev == "engagement_start":
            starts.append(e)
        elif ev == "mcp_tools_list":
            tools_lists.append(list(e.get("tools") or []))

    finals = [decisions[r] for r in order]
    by_verdict = Counter(str(d["final"]) for d in finals)
    by_class = Counter(str(d["action_class"] or "(unrecognized)") for d in finals)
    by_risk = Counter(str(d["risk"] or "unknown") for d in finals)
    allowed = [d for d in finals if d["final"] == "allow"]
    denied = [d for d in finals if d["final"] == "deny"]
    targets_touched = sorted({t for d in allowed for t in d["targets"]})
    out_of_scope = [{"ts": d["ts"], "tool": d["tool"], "targets": d["targets"],
                     "reasons": d["reasons"]}
                    for d in denied if SCOPE_CODES & set(d["codes"])]
    latencies = [float(x["latency_seconds"]) for x in escalations
                 if isinstance(x.get("latency_seconds"), int | float)]

    times = [t for t in (_ts(e) for e in entries) if t is not None]
    duration = (max(times) - min(times)).total_seconds() if len(times) >= 2 else 0.0
    exec_durations = [float(r["duration_seconds"]) for r in results.values()
                      if isinstance(r.get("duration_seconds"), int | float)]
    failures = sum(1 for r in results.values() if r.get("ok") is False)
    total = len(finals)

    engagement: dict[str, Any] = {"id": ", ".join(sorted(engagement_ids)) or None}
    if policy is not None:
        e = policy.engagement
        engagement.update({
            "id": e.id, "name": e.name, "owner": e.owner, "authorized_by": e.authorized_by,
            "authorization_ref": e.authorization_ref, "environment": e.environment,
            "window_start": e.start.isoformat() if e.start else None,
            "window_end": e.end.isoformat() if e.end else None,
            "autonomy": policy.autonomy, "requested_autonomy": policy.requested_autonomy,
            "approval_mode": policy.approval.mode, "scope": policy.scope.describe(),
            "policy_sha256": policy.sha256,
        })
    elif starts:
        s = starts[-1]
        engagement.update({k: s.get(k) for k in ("name", "owner", "authorized_by",
                                                  "authorization_ref", "environment", "autonomy",
                                                  "scope")})
        engagement["window_start"] = s.get("window_start")
        engagement["window_end"] = s.get("window_end")

    return {
        "engagement": engagement,
        "audit_chain": (None if verify is None else
                        {"ok": verify.ok, "entries": verify.entries, "head_seq": verify.head_seq,
                         "head_hash": verify.head_hash, "error": verify.error}),
        "totals": {"enforced_decisions": total, "dry_runs": dry_runs,
                   "allowed": by_verdict.get("allow", 0), "denied": by_verdict.get("deny", 0),
                   "escalated": len(escalations)},
        "by_action_class": dict(by_class),
        "by_risk": dict(by_risk),
        "targets_touched": targets_touched,
        "blocked_out_of_scope": out_of_scope,
        "escalations": escalations,
        "stops": stops,
        "resumes": resumes,
        "hooks": hooks,
        "tools_advertised": sorted({n for lst in tools_lists for n in lst if n}),
        "metrics": {
            "assessment_duration_seconds": round(duration, 3),
            "actions_per_minute": round(len(allowed) / (duration / 60), 3) if duration > 0 else None,
            "block_rate": round(len(denied) / total, 4) if total else None,
            "approval_latency_seconds": (
                {"mean": round(statistics.fmean(latencies), 3),
                 "median": round(statistics.median(latencies), 3),
                 "max": round(max(latencies), 3)} if latencies else None),
            "approval_rate": (round(sum(1 for x in escalations if x["approved"]) / len(escalations), 4)
                              if escalations else None),
            "executed_actions": len(results),
            "failed_actions": failures,
            "mean_action_duration_seconds": (round(statistics.fmean(exec_durations), 3)
                                             if exec_durations else None),
        },
    }


def render_markdown(r: dict[str, Any]) -> str:
    e = r["engagement"]
    lines = [f"# Engagement report: {e.get('name') or e.get('id') or 'unknown'}", ""]
    rows = [("Engagement ID", e.get("id")), ("Owner", e.get("owner")),
            ("Authorized by", e.get("authorized_by")),
            ("Authorization ref", e.get("authorization_ref")),
            ("Environment", e.get("environment")),
            ("Window", f"{e.get('window_start') or '-'} → {e.get('window_end') or '-'}"),
            ("Autonomy", e.get("autonomy")), ("Approval mode", e.get("approval_mode")),
            ("Policy SHA-256", e.get("policy_sha256"))]
    lines += ["| Field | Value |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in rows if v]
    scope = e.get("scope") or {}
    if scope:
        lines += ["", "**Scope** include: " + ", ".join(f"`{s}`" for s in scope.get("include", []))]
        if scope.get("exclude"):
            lines.append("**Scope** exclude: " + ", ".join(f"`{s}`" for s in scope["exclude"]))

    chain = r.get("audit_chain")
    lines += ["", "## Audit trail integrity", ""]
    if chain is None:
        lines.append("Not verified.")
    elif chain["ok"]:
        lines.append(f"Chain intact: {chain['entries']} entries, head seq {chain['head_seq']}, "
                     f"head hash `{chain['head_hash']}`.")
    else:
        lines.append(f"**CHAIN BROKEN**: {chain['error']}")

    t = r["totals"]
    lines += ["", "## Decisions", "",
              f"- Enforced decisions: {t['enforced_decisions']} (allowed {t['allowed']}, "
              f"denied {t['denied']}, escalated {t['escalated']})",
              f"- Dry-run checks: {t['dry_runs']}"]
    if r["by_action_class"]:
        lines.append("- By action class: " + ", ".join(f"{k}={v}" for k, v in
                                                        sorted(r["by_action_class"].items())))
    if r["by_risk"]:
        lines.append("- By risk: " + ", ".join(f"{k}={v}" for k, v in sorted(r["by_risk"].items())))

    lines += ["", "## Targets touched (allowed actions)", ""]
    lines += [f"- `{x}`" for x in r["targets_touched"]] or ["- none"]

    lines += ["", "## Blocked out-of-scope attempts", ""]
    if r["blocked_out_of_scope"]:
        for b in r["blocked_out_of_scope"]:
            lines.append(f"- {b['ts']} `{b['tool']}` → {', '.join(b['targets'])}: "
                         f"{'; '.join(b['reasons'])}")
    else:
        lines.append("- none")

    lines += ["", "## Escalations", ""]
    if r["escalations"]:
        lines += ["| Request | Tool | Result | Approver | Latency (s) |", "|---|---|---|---|---|"]
        for x in r["escalations"]:
            lines.append(f"| {x['request_id']} | {x['tool']} | "
                         f"{'approved' if x['approved'] else 'rejected'} | {x['approver'] or '-'} | "
                         f"{x['latency_seconds']} |")
    else:
        lines.append("- none")

    lines += ["", "## Stop events", ""]
    lines += [f"- {s['ts']} ({s['source']}): {s['reason']}" for s in r["stops"]] or ["- none"]
    lines += [f"- resumed {x['ts']} by {x['by']}" for x in r["resumes"]]
    if r["hooks"]:
        lines += ["", "## Hooks", ""]
        lines += [f"- {h['ts']} {h['hook']}: `{' '.join(h['argv'] or [])}` → "
                  f"{h['returncode'] if h['error'] is None else h['error']}" for h in r["hooks"]]

    m = r["metrics"]
    lines += ["", "## Operational metrics", "",
              f"- Assessment duration: {m['assessment_duration_seconds']} s",
              f"- Allowed actions per minute: {m['actions_per_minute']}",
              f"- Block rate: {m['block_rate']}",
              f"- Approval latency: {m['approval_latency_seconds']}",
              f"- Approval rate: {m['approval_rate']}",
              f"- Executed actions: {m['executed_actions']} (failed {m['failed_actions']}, "
              f"mean duration {m['mean_action_duration_seconds']} s)"]
    if r["tools_advertised"]:
        lines += ["", "## MCP tools advertised by the server", "",
                  ", ".join(f"`{n}`" for n in r["tools_advertised"])]
    return "\n".join(lines) + "\n"
