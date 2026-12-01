"""Human approval of escalated actions (supervised / semi-autonomous operation)."""

from __future__ import annotations

import contextlib
import getpass
import json
import os
import select
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .audit import utc_now


@dataclass
class ApprovalRequest:
    request_id: str
    engagement_id: str
    tool: str
    action_class: str | None
    risk: str | None
    targets: list[str]
    reasons: list[str]
    args: Any = None  # already redacted
    created: str = field(default_factory=utc_now)


@dataclass
class ApprovalResult:
    approved: bool
    mode: str
    approver: str | None = None
    note: str = ""
    latency_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Approver(Protocol):
    mode: str

    def request(self, req: ApprovalRequest) -> ApprovalResult: ...


def current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - getuser can raise several platform errors
        return "unknown"


class DenyApprover:
    """Rejects every escalation (unattended runs)."""

    mode = "deny"

    def request(self, req: ApprovalRequest) -> ApprovalResult:
        return ApprovalResult(False, self.mode, note="approval mode is 'deny': escalations are rejected")


class TTYApprover:
    """Asks on the controlling terminal (``/dev/tty``), so it also works when stdin/stdout
    carry a protocol such as MCP stdio."""

    mode = "tty"

    def __init__(self, timeout_seconds: float = 300.0, approvers: tuple[str, ...] = (),
                 tty_path: str = "/dev/tty") -> None:
        self.timeout = timeout_seconds
        self.approvers = approvers
        self.tty_path = tty_path

    def request(self, req: ApprovalRequest) -> ApprovalResult:
        started = time.monotonic()
        user = current_user()
        if self.approvers and user not in self.approvers:
            return ApprovalResult(False, self.mode, approver=user,
                                  note=f"local user '{user}' is not a listed approver")
        try:
            tty = open(self.tty_path, "r+", buffering=1, encoding="utf-8")  # noqa: SIM115
        except OSError:
            return ApprovalResult(False, self.mode, note="no terminal available for approval")
        with tty:
            tty.write("\n" + format_request(req) + "\n")
            tty.write(f"Approve as '{user}'? [y/N] (auto-reject in {int(self.timeout)}s): ")
            tty.flush()
            ready, _, _ = select.select([tty], [], [], self.timeout)
            if not ready:
                tty.write("\n[rulebound] approval timed out - rejected\n")
                return ApprovalResult(False, self.mode, approver=user, note="approval timed out",
                                      latency_seconds=time.monotonic() - started)
            answer = tty.readline().strip().lower()
        approved = answer in ("y", "yes")
        return ApprovalResult(approved, self.mode, approver=user,
                              note="approved on terminal" if approved else "rejected on terminal",
                              latency_seconds=time.monotonic() - started)


class FileApprover:
    """Writes ``<pending_dir>/<id>.json`` and waits for ``rulebound approve|reject <id>``."""

    mode = "file"

    def __init__(self, pending_dir: str | Path, timeout_seconds: float = 300.0,
                 poll_interval: float = 0.25) -> None:
        self.pending_dir = Path(pending_dir)
        self.timeout = timeout_seconds
        self.poll = poll_interval

    def request(self, req: ApprovalRequest) -> ApprovalResult:
        started = time.monotonic()
        self.pending_dir.mkdir(parents=True, exist_ok=True)
        pending = self.pending_dir / f"{req.request_id}.json"
        decision = self.pending_dir / f"{req.request_id}.decision.json"
        _atomic_write(pending, asdict(req))
        try:
            deadline = started + self.timeout
            while time.monotonic() < deadline:
                if decision.exists():
                    try:
                        data = json.loads(decision.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        time.sleep(self.poll)
                        continue
                    return ApprovalResult(bool(data.get("approved")), self.mode,
                                          approver=data.get("by"), note=str(data.get("note", "")),
                                          latency_seconds=time.monotonic() - started)
                time.sleep(self.poll)
            return ApprovalResult(False, self.mode, note="approval timed out",
                                  latency_seconds=time.monotonic() - started)
        finally:
            for f in (pending, decision):
                with contextlib.suppress(FileNotFoundError):
                    f.unlink()


def make_approver(mode: str, *, timeout_seconds: float, approvers: tuple[str, ...],
                  pending_dir: Path) -> Approver:
    if mode == "file":
        return FileApprover(pending_dir, timeout_seconds)
    if mode == "tty":
        return TTYApprover(timeout_seconds, approvers)
    return DenyApprover()


def list_pending(pending_dir: str | Path) -> list[dict[str, Any]]:
    d = Path(pending_dir)
    if not d.is_dir():
        return []
    out = []
    for f in sorted(d.glob("*.json")):
        if f.name.endswith(".decision.json"):
            continue
        try:
            out.append(json.loads(f.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return out


def write_decision(pending_dir: str | Path, request_id: str, *, approved: bool, by: str,
                   note: str = "") -> Path:
    d = Path(pending_dir)
    if not (d / f"{request_id}.json").exists():
        raise FileNotFoundError(f"no pending request with id {request_id!r} in {d}")
    target = d / f"{request_id}.decision.json"
    _atomic_write(target, {"approved": approved, "by": by, "note": note, "ts": utc_now()})
    return target


def format_request(req: ApprovalRequest) -> str:
    lines = [
        f"[rulebound] approval required  (request {req.request_id}, engagement {req.engagement_id})",
        f"  tool:    {req.tool}",
        f"  class:   {req.action_class or '(unrecognized)'}   risk: {req.risk or 'unknown'}",
        f"  targets: {', '.join(req.targets) if req.targets else '(none detected)'}",
    ]
    lines += [f"  why:     {r}" for r in req.reasons]
    if req.args is not None:
        text = json.dumps(req.args, ensure_ascii=False, default=str)
        lines.append(f"  args:    {text[:500]}{'...' if len(text) > 500 else ''}")
    return "\n".join(lines)


def _atomic_write(path: Path, data: Any) -> None:
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)
