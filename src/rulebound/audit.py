"""Tamper-evident, append-only audit trail (JSON Lines, hash-chained).

Every entry carries ``prev_hash`` and ``hash`` where::

    hash = SHA-256(prev_hash || canonical_json(entry without "hash"))

or HMAC-SHA-256 with a secret key when one is configured. Editing, deleting or
reordering any entry breaks the chain from that point on. Truncating the *end*
of the log cannot be detected from the log alone - anchor the head hash
(``rulebound audit head``) somewhere else, e.g. in a ticket or a SIEM.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # POSIX advisory locking; Windows falls back to an in-process lock only
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64
REDACTED = "[REDACTED]"
_HEADER_SECRET_RE = re.compile(r"(?i)\b((?:proxy-)?authorization\s*:\s*|(?:set-)?cookie\s*:\s*)\S.*$")
_TOKEN_SECRET_RE = re.compile(r"(?i)\b(bearer\s+|basic\s+)(?!\[REDACTED\])\S+")
_PROCESS_LOCK = threading.Lock()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------- redaction


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _key_is_secret(key: str, redact_keys: Iterable[str]) -> bool:
    k = _norm_key(key)
    for r in redact_keys:
        rk = _norm_key(r)
        if rk and (k == rk or k.startswith(rk) or k.endswith(rk)):
            return True
    return False


def redact(value: Any, redact_keys: Iterable[str]) -> Any:
    """Recursively replace values of secret-looking keys and inline credentials."""
    keys = tuple(redact_keys)
    if isinstance(value, dict):
        return {k: (REDACTED if isinstance(k, str) and _key_is_secret(k, keys) else redact(v, keys))
                for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact(v, keys) for v in value]
    if isinstance(value, str):
        value = _HEADER_SECRET_RE.sub(lambda m: m.group(1) + REDACTED, value)
        return _TOKEN_SECRET_RE.sub(lambda m: m.group(1) + REDACTED, value)
    return value


def redact_argv(argv: Iterable[str], redact_keys: Iterable[str]) -> list[str]:
    """Redact ``--password X`` / ``--token=X`` style arguments in a command line."""
    keys = tuple(redact_keys)
    out: list[str] = []
    hide_next = False
    for arg in argv:
        if hide_next:
            out.append(REDACTED)
            hide_next = False
            continue
        if arg.startswith("--") and len(arg) > 2:
            name, eq, _ = arg[2:].partition("=")
            if _key_is_secret(name, keys):
                if eq:
                    out.append(f"--{name}={REDACTED}")
                else:
                    out.append(arg)
                    hide_next = True
                continue
        out.append(redact(arg, keys))
    return out


# --------------------------------------------------------------------------- writer


class AuditLog:
    """Append-only hash-chained JSONL writer."""

    def __init__(self, path: str | Path, *, engagement_id: str = "", hmac_key: bytes | None = None,
                 policy_sha256: str = "") -> None:
        self.path = Path(path)
        self.engagement_id = engagement_id
        self.hmac_key = hmac_key
        self.policy_sha256 = policy_sha256
        self._lock_path = self.path.with_name(self.path.name + ".lock")

    @property
    def alg(self) -> str:
        return "hmac-sha256" if self.hmac_key else "sha256"

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _PROCESS_LOCK:
            if fcntl is None:  # pragma: no cover
                yield
                return
            with open(self._lock_path, "a") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._locked():
            last = last_entry(self.path)
            seq = int(last["seq"]) + 1 if last else 1
            prev = str(last["hash"]) if last else GENESIS
            entry: dict[str, Any] = {"seq": seq, "ts": utc_now(), "engagement_id": self.engagement_id,
                                     "event": event}
            if self.policy_sha256:
                entry["policy_sha256"] = self.policy_sha256
            entry.update({k: v for k, v in fields.items() if v is not None})
            entry["prev_hash"] = prev
            entry["alg"] = self.alg
            entry["hash"] = compute_hash(entry, prev, self.hmac_key)
            line = canonical_json(entry) + "\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            return entry


def compute_hash(entry: dict[str, Any], prev_hash: str, key: bytes | None) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    payload = (prev_hash + canonical_json(body)).encode("utf-8")
    if key:
        return hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------- reading


def _tail_lines(path: Path, max_bytes: int = 1 << 20) -> list[bytes]:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return []
    with open(path, "rb") as fh:
        start = max(0, size - max_bytes)
        fh.seek(start)
        data = fh.read()
    lines = data.splitlines()
    if start > 0 and lines:
        lines = lines[1:]  # first line is probably partial
    return [ln for ln in lines if ln.strip()]


def last_entry(path: str | Path) -> dict[str, Any] | None:
    p = Path(path)
    for raw in reversed(_tail_lines(p, 1 << 16)):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if isinstance(entry, dict) and "seq" in entry and "hash" in entry:
            return entry
    if p.exists() and p.stat().st_size > (1 << 16):
        for raw in reversed(_tail_lines(p, 1 << 24)):
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if isinstance(entry, dict) and "seq" in entry and "hash" in entry:
                return entry
    return None


def tail_entries(path: str | Path, max_bytes: int = 1 << 20) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for raw in _tail_lines(Path(path), max_bytes):
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if isinstance(entry, dict):
            out.append(entry)
    return out


def read_entries(path: str | Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                out.append(entry)
    return out


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head_seq: int | None = None
    head_hash: str | None = None
    broken_seq: int | None = None
    line: int | None = None
    error: str | None = None

    def summary(self) -> str:
        if self.ok:
            return f"OK: {self.entries} entries, chain intact (head seq={self.head_seq} hash={self.head_hash})"
        where = f"seq {self.broken_seq}" if self.broken_seq is not None else f"line {self.line}"
        return f"BROKEN at {where} (line {self.line}): {self.error}"


def verify_log(path: str | Path, hmac_key: bytes | None = None) -> VerifyResult:
    """Walk the whole chain and report the first inconsistency."""
    p = Path(path)
    if not p.exists():
        return VerifyResult(False, 0, error=f"audit log not found: {p}")
    prev = GENESIS
    expected_seq = 1
    count = 0
    last_hash: str | None = None
    with open(p, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error="line is not valid JSON")
            if not isinstance(entry, dict):
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error="entry is not a JSON object")
            seq = entry.get("seq")
            if seq != expected_seq:
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error=f"expected seq {expected_seq}, found {seq!r} "
                                          "(entry deleted, inserted or reordered)")
            if entry.get("prev_hash") != prev:
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error="prev_hash does not match the previous entry")
            alg = entry.get("alg", "sha256")
            if alg == "hmac-sha256" and not hmac_key:
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error="entry is HMAC-protected; provide the key to verify")
            key = hmac_key if alg == "hmac-sha256" else None
            if not hmac.compare_digest(str(entry.get("hash")), compute_hash(entry, prev, key)):
                return VerifyResult(False, count, broken_seq=expected_seq, line=lineno,
                                    error="hash mismatch (entry content was modified)")
            prev = str(entry["hash"])
            last_hash = prev
            expected_seq += 1
            count += 1
    if count == 0:
        return VerifyResult(False, 0, error="audit log is empty")
    return VerifyResult(True, count, head_seq=expected_seq - 1, head_hash=last_hash)


def load_hmac_key(env_name: str | None) -> bytes | None:
    if not env_name:
        return None
    value = os.environ.get(env_name, "")
    return value.encode("utf-8") if value else None
