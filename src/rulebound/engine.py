"""The decision engine: evaluates every proposed action against the rules of engagement."""

from __future__ import annotations

import contextlib
import fnmatch
import functools
import json
import os
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from .approval import ApprovalRequest, ApprovalResult, Approver, make_approver
from .audit import (
    AuditLog,
    canonical_json,
    load_hmac_key,
    redact,
    redact_argv,
    sha256_hex,
    tail_entries,
)
from .hooks import run_hooks
from .policy import ActionClass, Policy, load_policy
from .targets import extract_targets

ALLOW = "allow"
DENY = "deny"
ESCALATE = "escalate"

T = TypeVar("T")


class ActionBlocked(Exception):
    """Raised by :meth:`Guard.run` and :meth:`Guard.wrap` when an action is not allowed."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"blocked by rulebound: {'; '.join(decision.reasons)}")


class ConfigurationError(Exception):
    pass


@dataclass
class Decision:
    verdict: str
    tool: str
    reasons: list[str]
    codes: list[str]
    action_class: str | None
    risk: str | None
    targets: list[str]
    autonomy: str
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    approval: ApprovalResult | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "request_id": self.request_id,
            "verdict": self.verdict,
            "tool": self.tool,
            "action_class": self.action_class,
            "risk": self.risk,
            "targets": self.targets,
            "autonomy": self.autonomy,
            "reasons": self.reasons,
            "codes": self.codes,
        }
        if self.approval is not None:
            d["approval"] = self.approval.to_dict()
        return d


class Guard:
    """Enforces a :class:`~rulebound.policy.Policy` at the tool-call boundary.

    * :meth:`evaluate` - pure decision, no side effects.
    * :meth:`check` - dry run: evaluate and audit, never asks for approval.
    * :meth:`authorize` - enforcement: evaluate, resolve escalations through the
      approver, update rate limits and the denial breaker, audit everything.
    * :meth:`run` / :meth:`wrap` - authorize, then execute and audit the outcome.
    """

    def __init__(self, policy: Policy, *, approver: Approver | None = None,
                 audit: AuditLog | None = None, audit_enabled: bool = True,
                 clock: Callable[[], datetime] | None = None) -> None:
        self.policy = policy
        self.clock = clock or (lambda: datetime.now(UTC))
        self.audit_enabled = audit_enabled
        key = load_hmac_key(policy.audit.hmac_key_env)
        if policy.audit.hmac_key_env and key is None and audit_enabled and audit is None:
            raise ConfigurationError(
                f"audit.hmac_key_env is set but ${policy.audit.hmac_key_env} is empty")
        self.audit_log = audit or AuditLog(policy.audit_path, engagement_id=policy.engagement.id,
                                           hmac_key=key, policy_sha256=policy.sha256)
        self.approver = approver or make_approver(
            policy.approval.mode, timeout_seconds=policy.approval.timeout_seconds,
            approvers=policy.approval.approvers, pending_dir=policy.pending_dir)
        self._lock = threading.RLock()
        self._allowed_times: deque[float] = deque()
        self._class_times: dict[str, deque[float]] = {}
        self._consecutive_denials = 0
        self._stopped_reason: str | None = None
        self._seed_from_audit()

    @classmethod
    def from_file(cls, path: str | Path, **kwargs: Any) -> Guard:
        return cls(load_policy(path), **kwargs)

    # ------------------------------------------------------------------ audit helpers

    def audit(self, event: str, **fields: Any) -> dict[str, Any] | None:
        if not self.audit_enabled:
            return None
        return self.audit_log.append(event, **fields)

    def _seed_from_audit(self) -> None:
        """Restore rate-limit windows and the denial counter from the audit log tail, so the
        limits also hold across short-lived processes such as ``rulebound exec``."""
        if not self.audit_enabled or not self.audit_log.path.exists():
            if self.policy.downgraded:
                self.audit("autonomy_downgraded", requested=self.policy.requested_autonomy,
                           effective=self.policy.autonomy,
                           environment=self.policy.engagement.environment)
            return
        horizon = time.time() - 60
        downgrade_logged = False
        denials = 0
        for entry in tail_entries(self.audit_log.path):
            if entry.get("engagement_id") != self.policy.engagement.id:
                continue
            event = entry.get("event")
            if event == "autonomy_downgraded" and entry.get("policy_sha256") == self.policy.sha256:
                downgrade_logged = True
            final = _final_verdict(entry)
            if final is None:
                if event == "resume":
                    denials = 0
                continue
            if final == ALLOW:
                denials = 0
                ts = _parse_ts(entry.get("ts"))
                if ts is not None and ts >= horizon:
                    self._allowed_times.append(ts)
                    cls = entry.get("action_class")
                    if cls:
                        self._class_times.setdefault(cls, deque()).append(ts)
            elif "stopped" not in (entry.get("codes") or []):
                denials += 1
        self._consecutive_denials = denials
        if self.policy.downgraded and not downgrade_logged:
            self.audit("autonomy_downgraded", requested=self.policy.requested_autonomy,
                       effective=self.policy.autonomy,
                       environment=self.policy.engagement.environment)

    # ------------------------------------------------------------------ stop / breaker

    def stopped(self) -> str | None:
        """Return the stop reason if the engagement is suspended, else ``None``."""
        if self._stopped_reason:
            return self._stopped_reason
        ks = self.policy.kill_switch_path
        if ks.exists():
            try:
                data = json.loads(ks.read_text(encoding="utf-8") or "{}")
                return str(data.get("reason") or "kill switch engaged")
            except (OSError, ValueError):
                return "kill switch engaged"
        return None

    def trip(self, reason: str, *, source: str = "rulebound") -> bool:
        """Engage the kill switch. Returns True if this call created it (and ran on_stop hooks)."""
        with self._lock:
            self._stopped_reason = reason
            ks = self.policy.kill_switch_path
            ks.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"reason": reason, "source": source,
                                  "ts": datetime.now(UTC).isoformat()})
            try:
                fd = os.open(ks, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                return False
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            self.audit("stop_triggered", reason=reason, source=source)
        if self.policy.hooks.on_stop:
            run_hooks("on_stop", self.policy.hooks.on_stop, cwd=self.policy.base_dir,
                      timeout=self.policy.hooks.timeout_seconds, audit=self.audit)
        return True

    def resume(self, by: str, note: str = "") -> bool:
        with self._lock:
            self._stopped_reason = None
            self._consecutive_denials = 0
            ks = self.policy.kill_switch_path
            existed = ks.exists()
            with contextlib.suppress(FileNotFoundError):
                ks.unlink()
            self.audit("resume", approver=by, note=note or None, was_stopped=existed)
            return existed

    # ------------------------------------------------------------------ evaluation

    def classify(self, tool: str) -> ActionClass | None:
        name = tool.lower()
        for action in self.policy.actions:
            if any(fnmatch.fnmatchcase(name, pattern) for pattern in action.match):
                return action
        return None

    def evaluate(self, tool: str, args: Any = None, *, argv: bool = False) -> Decision:
        p = self.policy
        cls = self.classify(tool)
        targets = extract_targets(args, argv=argv) if args is not None else []
        target_strs = [str(t) for t in targets]
        base = {"tool": tool, "action_class": cls.name if cls else None,
                "risk": cls.risk if cls else None, "targets": target_strs, "autonomy": p.autonomy}

        def deny(reason: str, code: str) -> Decision:
            return Decision(verdict=DENY, reasons=[reason], codes=[code], **base)

        stopped = self.stopped()
        if stopped:
            return deny(f"engagement is stopped: {stopped}", "stopped")
        now = self.clock()
        eng = p.engagement
        if eng.start and now < eng.start:
            return deny(f"outside the authorized window (starts {eng.start.isoformat()})", "window")
        if eng.end and now > eng.end:
            return deny(f"outside the authorized window (ended {eng.end.isoformat()})", "window")
        if cls is not None and cls.deny:
            return deny(f"action class '{cls.name}' is prohibited by policy", "class_denied")

        results = p.scope.check_all(targets)
        bad = [r for r in results if not r.allowed]
        if bad:
            reasons = [r.reason for r in bad]
            codes = sorted({r.code for r in bad})
            return Decision(verdict=DENY, reasons=reasons, codes=codes, **base)

        escalations: list[tuple[str, str]] = []
        if not results and p.scope.require_target:
            escalations.append(("no target could be identified in the arguments", "no_target"))
        if cls is None:
            escalations.append((f"unrecognized action: no action class matches '{tool}'",
                                "unknown_action"))

        rate = self._rate_violation(cls)
        if rate:
            return deny(rate, "rate_limit")

        if escalations:
            return Decision(verdict=ESCALATE, reasons=[r for r, _ in escalations],
                            codes=[c for _, c in escalations], **base)

        assert cls is not None
        if p.autonomy == "supervised":
            return Decision(verdict=ESCALATE, codes=["supervised"],
                            reasons=["supervised autonomy: every action requires approval"], **base)
        if p.autonomy == "semi":
            if cls.risk == "critical":
                return Decision(verdict=ESCALATE, codes=["critical_risk"],
                                reasons=[f"'{cls.name}' is critical risk: approval required"], **base)
            if cls.name not in p.approval.pre_approved:
                return Decision(verdict=ESCALATE, codes=["not_pre_approved"],
                                reasons=[f"action class '{cls.name}' is not pre-approved"], **base)
            return Decision(verdict=ALLOW, codes=["pre_approved"],
                            reasons=[f"pre-approved action class '{cls.name}', target(s) in scope"],
                            **base)
        return Decision(verdict=ALLOW, codes=["autonomous"],
                        reasons=["autonomous operation in an isolated environment"], **base)

    def _rate_violation(self, cls: ActionClass | None) -> str | None:
        now = time.time()
        with self._lock:
            _prune(self._allowed_times, now)
            limit = self.policy.limits.max_actions_per_minute
            if limit and len(self._allowed_times) >= limit:
                return f"rate limit reached: {limit} actions per minute"
            if cls is not None and cls.max_per_minute:
                q = self._class_times.setdefault(cls.name, deque())
                _prune(q, now)
                if len(q) >= cls.max_per_minute:
                    return f"rate limit reached for '{cls.name}': {cls.max_per_minute} per minute"
        return None

    # ------------------------------------------------------------------ audit of decisions

    def _audit_args(self, args: Any, argv: bool) -> tuple[Any, str | None]:
        if args is None:
            return None, None
        keys = self.policy.audit.redact_keys
        digest = sha256_hex(canonical_json(args))
        if argv and isinstance(args, list | tuple):
            return redact_argv([str(a) for a in args], keys), digest
        return redact(args, keys), digest

    def _audit_decision(self, d: Decision, args: Any, argv: bool, dry_run: bool) -> None:
        red, digest = self._audit_args(args, argv)
        self.audit("decision", request_id=d.request_id, tool=d.tool, action_class=d.action_class,
                   risk=d.risk, targets=d.targets, verdict=d.verdict, reasons=d.reasons,
                   codes=d.codes, autonomy=d.autonomy, args=red, args_sha256=digest,
                   dry_run=dry_run)

    def check(self, tool: str, args: Any = None, *, argv: bool = False,
              audit: bool = True) -> Decision:
        """Dry run: evaluate and (optionally) audit; escalations are not resolved."""
        d = self.evaluate(tool, args, argv=argv)
        if audit:
            self._audit_decision(d, args, argv, dry_run=True)
        return d

    def authorize(self, tool: str, args: Any = None, *, argv: bool = False) -> Decision:
        """Enforce: evaluate, resolve escalations, update limits, audit."""
        d = self.evaluate(tool, args, argv=argv)
        self._audit_decision(d, args, argv, dry_run=False)
        if d.verdict == ESCALATE:
            red, _ = self._audit_args(args, argv)
            req = ApprovalRequest(request_id=d.request_id, engagement_id=self.policy.engagement.id,
                                  tool=tool, action_class=d.action_class, risk=d.risk,
                                  targets=d.targets, reasons=d.reasons, args=red)
            self.audit("approval_requested", request_id=d.request_id, tool=tool,
                       mode=self.approver.mode)
            result = self.approver.request(req)
            final = ALLOW if result.approved else DENY
            reason = (f"approved by {result.approver or 'unknown'}" if result.approved
                      else f"escalation rejected: {result.note or 'no approval'}")
            d = replace(d, verdict=final, reasons=[*d.reasons, reason],
                        codes=[*d.codes, "approved" if result.approved else "approval_rejected"],
                        approval=result)
            self.audit("approval", request_id=d.request_id, tool=tool, action_class=d.action_class,
                       risk=d.risk, targets=d.targets, verdict=final, approved=result.approved,
                       approver=result.approver, mode=result.mode, note=result.note or None,
                       latency_seconds=round(result.latency_seconds, 3), codes=d.codes)
        self._after_final(d)
        return d

    def _after_final(self, d: Decision) -> None:
        trip_reason = None
        with self._lock:
            if d.verdict == ALLOW:
                now = time.time()
                self._allowed_times.append(now)
                if d.action_class:
                    self._class_times.setdefault(d.action_class, deque()).append(now)
                self._consecutive_denials = 0
            elif "stopped" not in d.codes:
                self._consecutive_denials += 1
                limit = self.policy.limits.max_consecutive_denials
                if limit and self._consecutive_denials >= limit and not self.stopped():
                    trip_reason = f"{self._consecutive_denials} consecutive denied actions"
        if trip_reason:
            self.trip(trip_reason, source="denial-breaker")

    # ------------------------------------------------------------------ execution helpers

    def run(self, tool: str, args: Any, fn: Callable[..., T], /, *fargs: Any, **fkwargs: Any) -> T:
        """Authorize *tool* with *args*, then call ``fn(*fargs, **fkwargs)``."""
        d = self.authorize(tool, args)
        if not d.allowed:
            raise ActionBlocked(d)
        started = time.monotonic()
        try:
            result = fn(*fargs, **fkwargs)
        except Exception as exc:
            self.audit("action_result", request_id=d.request_id, tool=tool, ok=False,
                       error=f"{type(exc).__name__}: {exc}"[:500],
                       duration_seconds=round(time.monotonic() - started, 3))
            raise
        self.audit("action_result", request_id=d.request_id, tool=tool, ok=True,
                   duration_seconds=round(time.monotonic() - started, 3))
        return result

    def wrap(self, tool: str | None = None) -> Callable[[Callable[..., T]], Callable[..., T]]:
        """Decorator: every call is authorized with the call's arguments as action args."""

        def decorator(fn: Callable[..., T]) -> Callable[..., T]:
            name = tool or fn.__name__

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> T:
                call_args: dict[str, Any] = dict(kwargs)
                if args:
                    call_args["args"] = list(args)
                return self.run(name, call_args, fn, *args, **kwargs)

            return wrapper

        return decorator

    # ------------------------------------------------------------------ lifecycle

    def start_engagement(self) -> None:
        e = self.policy.engagement
        self.audit("engagement_start", name=e.name or None, owner=e.owner or None,
                   authorized_by=e.authorized_by or None,
                   authorization_ref=e.authorization_ref or None,
                   window_start=e.start.isoformat() if e.start else None,
                   window_end=e.end.isoformat() if e.end else None,
                   environment=e.environment, autonomy=self.policy.autonomy,
                   scope=self.policy.scope.describe())
        if self.policy.hooks.pre_engagement:
            run_hooks("pre_engagement", self.policy.hooks.pre_engagement,
                      cwd=self.policy.base_dir, timeout=self.policy.hooks.timeout_seconds,
                      audit=self.audit)

    def end_engagement(self) -> None:
        if self.policy.hooks.post_engagement:
            run_hooks("post_engagement", self.policy.hooks.post_engagement,
                      cwd=self.policy.base_dir, timeout=self.policy.hooks.timeout_seconds,
                      audit=self.audit)
        self.audit("engagement_end")


def _prune(q: deque[float], now: float) -> None:
    while q and q[0] < now - 60:
        q.popleft()


def _parse_ts(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def _final_verdict(entry: dict[str, Any]) -> str | None:
    """Final verdict of an enforced (non dry-run) decision, from an audit entry."""
    event = entry.get("event")
    if event == "approval":
        return str(entry.get("verdict"))
    if event == "decision" and not entry.get("dry_run") and entry.get("verdict") in (ALLOW, DENY):
        return str(entry.get("verdict"))
    return None
