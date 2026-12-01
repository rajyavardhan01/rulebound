"""Policy (rules of engagement) loading and validation.

A policy is a TOML (preferred), JSON or YAML document. Relative paths inside a
policy (audit log, kill-switch file, pending-approvals directory) are resolved
relative to the directory that contains the policy file.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .scope import Scope, ScopeError

ENVIRONMENTS = ("isolated", "staging", "production")
AUTONOMY_LEVELS = ("supervised", "semi", "autonomous")
RISK_LEVELS = ("low", "medium", "high", "critical")
APPROVAL_MODES = ("tty", "file", "deny")
DEFAULT_REDACT_KEYS = ("password", "passwd", "token", "secret", "api_key", "apikey", "authorization",
                       "cookie", "private_key")

_KNOWN_KEYS: dict[str, set[str]] = {
    "": {"engagement", "scope", "autonomy", "action", "actions", "approval", "limits", "stop", "hooks",
         "audit"},
    "engagement": {"id", "name", "owner", "authorized_by", "authorization_ref", "start", "end",
                   "environment"},
    "scope": {"include", "exclude", "require_target", "ignore_targets"},
    "autonomy": {"level"},
    "action": {"name", "match", "risk", "deny", "max_per_minute", "description"},
    "approval": {"mode", "pre_approved", "timeout_seconds", "approvers", "pending_dir"},
    "limits": {"max_actions_per_minute", "max_consecutive_denials"},
    "stop": {"kill_switch_file", "health_check", "health_checks"},
    "health_check": {"url", "interval_seconds", "timeout_seconds", "max_latency_ms", "max_failures"},
    "hooks": {"pre_engagement", "on_stop", "post_engagement", "timeout_seconds"},
    "audit": {"path", "redact_keys", "hmac_key_env"},
}


class PolicyError(Exception):
    """Raised when a policy cannot be loaded. ``errors`` holds one message per problem."""

    def __init__(self, errors: list[str], warnings: list[str] | None = None) -> None:
        self.errors = errors
        self.warnings = warnings or []
        super().__init__("invalid policy:\n  " + "\n  ".join(errors))


@dataclass(frozen=True)
class Engagement:
    id: str
    name: str = ""
    owner: str = ""
    authorized_by: str = ""
    authorization_ref: str = ""
    start: datetime | None = None
    end: datetime | None = None
    environment: str = "staging"


@dataclass(frozen=True)
class ActionClass:
    name: str
    match: tuple[str, ...]
    risk: str = "medium"
    deny: bool = False
    max_per_minute: int | None = None
    description: str = ""


@dataclass(frozen=True)
class ApprovalConfig:
    mode: str = "tty"
    pre_approved: tuple[str, ...] = ()
    timeout_seconds: float = 300.0
    approvers: tuple[str, ...] = ()
    pending_dir: str = ".rulebound/pending"


@dataclass(frozen=True)
class Limits:
    max_actions_per_minute: int | None = 60
    max_consecutive_denials: int | None = 20


@dataclass(frozen=True)
class HealthCheck:
    url: str
    interval_seconds: float = 15.0
    timeout_seconds: float = 5.0
    max_latency_ms: float | None = None
    max_failures: int = 3


@dataclass(frozen=True)
class StopConfig:
    kill_switch_file: str = ".rulebound/STOP"
    health_checks: tuple[HealthCheck, ...] = ()


@dataclass(frozen=True)
class Hooks:
    pre_engagement: tuple[tuple[str, ...], ...] = ()
    on_stop: tuple[tuple[str, ...], ...] = ()
    post_engagement: tuple[tuple[str, ...], ...] = ()
    timeout_seconds: float = 300.0


@dataclass(frozen=True)
class AuditConfig:
    path: str = ".rulebound/audit.jsonl"
    redact_keys: tuple[str, ...] = DEFAULT_REDACT_KEYS
    hmac_key_env: str | None = None


@dataclass(frozen=True)
class Policy:
    engagement: Engagement
    scope: Scope
    requested_autonomy: str
    autonomy: str
    actions: tuple[ActionClass, ...]
    approval: ApprovalConfig
    limits: Limits
    stop: StopConfig
    hooks: Hooks
    audit: AuditConfig
    base_dir: Path
    source: str = "<memory>"
    sha256: str = ""
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def downgraded(self) -> bool:
        return self.requested_autonomy != self.autonomy

    def resolve(self, relative: str) -> Path:
        path = Path(relative).expanduser()
        return path if path.is_absolute() else (self.base_dir / path)

    @property
    def audit_path(self) -> Path:
        return self.resolve(self.audit.path)

    @property
    def kill_switch_path(self) -> Path:
        return self.resolve(self.stop.kill_switch_file)

    @property
    def pending_dir(self) -> Path:
        return self.resolve(self.approval.pending_dir)

    def action_class(self, name: str) -> ActionClass | None:
        for action in self.actions:
            if action.name == name:
                return action
        return None


# --------------------------------------------------------------------------- loading


def read_policy_data(path: str | Path) -> tuple[dict[str, Any], bytes]:
    """Parse a policy file into a plain dict, based on its extension."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise PolicyError([f"cannot read policy file {p}: {exc.strerror or exc}"]) from exc
    suffix = p.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(raw.decode("utf-8"))
        elif suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore[import-untyped]
            except ImportError as exc:
                raise PolicyError(
                    ["YAML policies need PyYAML (pip install 'rulebound[yaml]'); "
                     "TOML and JSON work without extra dependencies"]
                ) from exc
            data = yaml.safe_load(raw.decode("utf-8"))
        else:
            data = tomllib.loads(raw.decode("utf-8"))
    except PolicyError:
        raise
    except (ValueError, UnicodeDecodeError) as exc:  # tomllib/json errors subclass ValueError
        raise PolicyError([f"{p}: parse error: {exc}"]) from exc
    except Exception as exc:  # noqa: BLE001 - YAML raises its own error hierarchy
        raise PolicyError([f"{p}: parse error: {exc}"]) from exc
    if not isinstance(data, dict):
        raise PolicyError([f"{p}: top level must be a table/object"])
    return data, raw


def load_policy(path: str | Path) -> Policy:
    """Load and validate a policy file. Raises :class:`PolicyError` on any error."""
    p = Path(path).expanduser().resolve()
    data, raw = read_policy_data(p)
    return parse_policy(data, base_dir=p.parent, source=str(p),
                        sha256=hashlib.sha256(raw).hexdigest())


def parse_policy(data: dict[str, Any], *, base_dir: str | Path = ".", source: str = "<memory>",
                 sha256: str | None = None) -> Policy:
    """Validate a policy dict and build a :class:`Policy`."""
    v = _Validator()
    v.unknown_keys(data, "", "")

    # [engagement]
    eng = v.table(data, "engagement", required=True)
    v.unknown_keys(eng, "engagement", "engagement")
    eng_id = v.string(eng, "engagement.id", "id", required=True)
    start = v.timestamp(eng, "engagement.start", "start")
    end = v.timestamp(eng, "engagement.end", "end")
    if start and end and end <= start:
        v.error("engagement.end: must be after engagement.start")
    if start is None or end is None:
        v.warn("engagement.start/end not set: actions are not limited to an assessment window")
    environment = v.choice(eng, "engagement.environment", "environment", ENVIRONMENTS, "staging")
    authorized_by = v.string(eng, "engagement.authorized_by", "authorized_by")
    if not authorized_by:
        v.warn("engagement.authorized_by not set: record who authorized this engagement")
    engagement = Engagement(
        id=eng_id or "unnamed",
        name=v.string(eng, "engagement.name", "name"),
        owner=v.string(eng, "engagement.owner", "owner"),
        authorized_by=authorized_by,
        authorization_ref=v.string(eng, "engagement.authorization_ref", "authorization_ref"),
        start=start,
        end=end,
        environment=environment,
    )

    # [scope]
    sc = v.table(data, "scope", required=True)
    v.unknown_keys(sc, "scope", "scope")
    include = v.string_list(sc, "scope.include", "include")
    exclude = v.string_list(sc, "scope.exclude", "exclude")
    ignore = v.string_list(sc, "scope.ignore_targets", "ignore_targets")
    require_target = v.boolean(sc, "scope.require_target", "require_target", True)
    if not include and "include" in sc:
        v.warn("scope.include is empty: every action with a target will be denied")
    scope = Scope(include=(), exclude=())
    try:
        scope = Scope(include=include, exclude=exclude, require_target=require_target,
                      ignore_targets=ignore)
    except ScopeError as exc:
        for msg in exc.errors:
            v.error(msg)

    # [autonomy]
    au = v.table(data, "autonomy")
    v.unknown_keys(au, "autonomy", "autonomy")
    requested = v.choice(au, "autonomy.level", "level", AUTONOMY_LEVELS, "supervised")
    effective = requested
    if requested == "autonomous" and environment != "isolated":
        effective = "semi"
        v.warn(f"autonomy.level 'autonomous' is only honored when engagement.environment = "
               f"'isolated' (environment is '{environment}'); downgraded to 'semi'")

    # [[action]]
    raw_actions = data.get("action", data.get("actions", []))
    actions: list[ActionClass] = []
    if not isinstance(raw_actions, list):
        v.error("action: must be an array of tables ([[action]])")
        raw_actions = []
    seen: set[str] = set()
    for i, item in enumerate(raw_actions):
        path = f"action[{i}]"
        if not isinstance(item, dict):
            v.error(f"{path}: must be a table")
            continue
        v.unknown_keys(item, "action", path)
        name = v.string(item, f"{path}.name", "name", required=True)
        if name in seen:
            v.error(f"{path}.name: duplicate action class '{name}'")
        seen.add(name)
        match = v.string_list(item, f"{path}.match", "match")
        if not match:
            v.error(f"{path}.match: at least one tool-name pattern is required")
        mpm = v.positive_int(item, f"{path}.max_per_minute", "max_per_minute")
        actions.append(ActionClass(
            name=name,
            match=tuple(m.lower() for m in match),
            risk=v.choice(item, f"{path}.risk", "risk", RISK_LEVELS, "medium"),
            deny=v.boolean(item, f"{path}.deny", "deny", False),
            max_per_minute=mpm,
            description=v.string(item, f"{path}.description", "description"),
        ))
    if not actions:
        v.warn("no [[action]] classes defined: every action is unrecognized and will escalate")

    # [approval]
    ap = v.table(data, "approval")
    v.unknown_keys(ap, "approval", "approval")
    pre = v.string_list(ap, "approval.pre_approved", "pre_approved")
    for i, name in enumerate(pre):
        if name not in seen:
            v.error(f"approval.pre_approved[{i}]: unknown action class '{name}'")
    timeout = v.number(ap, "approval.timeout_seconds", "timeout_seconds", 300.0)
    approval = ApprovalConfig(
        mode=v.choice(ap, "approval.mode", "mode", APPROVAL_MODES, "tty"),
        pre_approved=tuple(pre),
        timeout_seconds=timeout,
        approvers=tuple(v.string_list(ap, "approval.approvers", "approvers")),
        pending_dir=v.string(ap, "approval.pending_dir", "pending_dir") or ".rulebound/pending",
    )

    # [limits]
    li = v.table(data, "limits")
    v.unknown_keys(li, "limits", "limits")
    limits = Limits(
        max_actions_per_minute=v.positive_int(li, "limits.max_actions_per_minute",
                                              "max_actions_per_minute", 60),
        max_consecutive_denials=v.positive_int(li, "limits.max_consecutive_denials",
                                               "max_consecutive_denials", 20),
    )

    # [stop]
    st = v.table(data, "stop")
    v.unknown_keys(st, "stop", "stop")
    checks_raw = st.get("health_check", st.get("health_checks", []))
    if isinstance(checks_raw, dict):
        checks_raw = [checks_raw]
    checks: list[HealthCheck] = []
    if not isinstance(checks_raw, list):
        v.error("stop.health_check: must be an array of tables ([[stop.health_check]])")
        checks_raw = []
    for i, item in enumerate(checks_raw):
        path = f"stop.health_check[{i}]"
        if not isinstance(item, dict):
            v.error(f"{path}: must be a table")
            continue
        v.unknown_keys(item, "health_check", path)
        url = v.string(item, f"{path}.url", "url", required=True)
        if url and not url.lower().startswith(("http://", "https://")):
            v.error(f"{path}.url: must be an http(s) URL")
        latency = item.get("max_latency_ms")
        checks.append(HealthCheck(
            url=url,
            interval_seconds=v.number(item, f"{path}.interval_seconds", "interval_seconds", 15.0),
            timeout_seconds=v.number(item, f"{path}.timeout_seconds", "timeout_seconds", 5.0),
            max_latency_ms=(v.number(item, f"{path}.max_latency_ms", "max_latency_ms", 0.0)
                            if latency is not None else None),
            max_failures=v.positive_int(item, f"{path}.max_failures", "max_failures", 3) or 3,
        ))
    stop = StopConfig(
        kill_switch_file=v.string(st, "stop.kill_switch_file", "kill_switch_file")
        or ".rulebound/STOP",
        health_checks=tuple(checks),
    )

    # [hooks]
    ho = v.table(data, "hooks")
    v.unknown_keys(ho, "hooks", "hooks")
    hooks = Hooks(
        pre_engagement=v.argv_list(ho, "hooks.pre_engagement", "pre_engagement"),
        on_stop=v.argv_list(ho, "hooks.on_stop", "on_stop"),
        post_engagement=v.argv_list(ho, "hooks.post_engagement", "post_engagement"),
        timeout_seconds=v.number(ho, "hooks.timeout_seconds", "timeout_seconds", 300.0),
    )

    # [audit]
    au2 = v.table(data, "audit")
    v.unknown_keys(au2, "audit", "audit")
    redact = v.string_list(au2, "audit.redact_keys", "redact_keys") if "redact_keys" in au2 \
        else list(DEFAULT_REDACT_KEYS)
    audit = AuditConfig(
        path=v.string(au2, "audit.path", "path") or ".rulebound/audit.jsonl",
        redact_keys=tuple(redact),
        hmac_key_env=v.string(au2, "audit.hmac_key_env", "hmac_key_env") or None,
    )

    if v.errors:
        raise PolicyError(v.errors, v.warnings)

    if sha256 is None:
        sha256 = hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()
    return Policy(
        engagement=engagement,
        scope=scope,
        requested_autonomy=requested,
        autonomy=effective,
        actions=tuple(actions),
        approval=approval,
        limits=limits,
        stop=stop,
        hooks=hooks,
        audit=audit,
        base_dir=Path(base_dir).expanduser().resolve(),
        source=source,
        sha256=sha256,
        warnings=tuple(v.warnings),
    )


def validate_file(path: str | Path) -> tuple[list[str], list[str]]:
    """Return ``(errors, warnings)`` for a policy file without raising."""
    try:
        policy = load_policy(path)
    except PolicyError as exc:
        return exc.errors, exc.warnings
    return [], list(policy.warnings)


# --------------------------------------------------------------------------- validator


class _Validator:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def unknown_keys(self, table: dict[str, Any], kind: str, path: str) -> None:
        known = _KNOWN_KEYS.get(kind, set())
        for key in table:
            if key not in known:
                where = f"{path}.{key}" if path else key
                self.warn(f"{where}: unknown key (ignored)")

    def table(self, data: dict[str, Any], key: str, required: bool = False) -> dict[str, Any]:
        value = data.get(key)
        if value is None:
            if required:
                self.error(f"{key}: required table is missing")
            return {}
        if not isinstance(value, dict):
            self.error(f"{key}: must be a table")
            return {}
        return value

    def string(self, table: dict[str, Any], path: str, key: str, required: bool = False) -> str:
        value = table.get(key)
        if value is None:
            if required:
                self.error(f"{path}: required")
            return ""
        if not isinstance(value, str):
            self.error(f"{path}: must be a string")
            return ""
        if required and not value.strip():
            self.error(f"{path}: must not be empty")
        return value

    def string_list(self, table: dict[str, Any], path: str, key: str) -> list[str]:
        value = table.get(key)
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            self.error(f"{path}: must be a list of strings")
            return []
        out: list[str] = []
        for i, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                self.error(f"{path}[{i}]: must be a non-empty string")
                continue
            out.append(item.strip())
        return out

    def boolean(self, table: dict[str, Any], path: str, key: str, default: bool) -> bool:
        value = table.get(key, default)
        if not isinstance(value, bool):
            self.error(f"{path}: must be true or false")
            return default
        return value

    def number(self, table: dict[str, Any], path: str, key: str, default: float) -> float:
        value = table.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
            self.error(f"{path}: must be a non-negative number")
            return default
        return float(value)

    def positive_int(self, table: dict[str, Any], path: str, key: str,
                     default: int | None = None) -> int | None:
        value = table.get(key, default)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            self.error(f"{path}: must be a positive integer")
            return default
        return value

    def choice(self, table: dict[str, Any], path: str, key: str, choices: tuple[str, ...],
               default: str) -> str:
        value = table.get(key, default)
        if value not in choices:
            self.error(f"{path}: must be one of {', '.join(choices)} (got {value!r})")
            return default
        return str(value)

    def timestamp(self, table: dict[str, Any], path: str, key: str) -> datetime | None:
        value = table.get(key)
        if value is None:
            return None
        if isinstance(value, datetime):  # TOML native datetimes
            dt = value
        elif isinstance(value, str):
            try:
                dt = datetime.fromisoformat(value.strip())
            except ValueError:
                self.error(f"{path}: not an ISO-8601 timestamp: {value!r}")
                return None
        else:
            self.error(f"{path}: must be an ISO-8601 timestamp")
            return None
        if dt.tzinfo is None or dt.utcoffset() is None:
            self.error(f"{path}: timestamp must include a UTC offset (e.g. 2026-12-01T09:00:00-08:00)")
            return None
        return dt

    def argv_list(self, table: dict[str, Any], path: str, key: str) -> tuple[tuple[str, ...], ...]:
        value = table.get(key)
        if value is None:
            return ()
        if not isinstance(value, list):
            self.error(f"{path}: must be a list of argv lists, e.g. [[\"./restore.sh\", \"--all\"]]")
            return ()
        out: list[tuple[str, ...]] = []
        for i, cmd in enumerate(value):
            if isinstance(cmd, str):
                self.error(f"{path}[{i}]: must be an argv list (got a string; hooks never use a "
                           f"shell) — write [\"{cmd}\"] or split the arguments")
                continue
            if not isinstance(cmd, list) or not cmd or not all(isinstance(a, str) for a in cmd):
                self.error(f"{path}[{i}]: must be a non-empty list of strings")
                continue
            out.append(tuple(cmd))
        return tuple(out)
