"""Engagement scope: which hosts, networks and URLs an agent may touch.

Semantics (exclusions always win):

* ``10.20.0.0/16`` - an IP target must be inside the network; a CIDR or range
  target must be *wholly contained*. For exclusions any *overlap* is enough.
* ``app.example.com`` / ``app.example.com:8443`` - exact host (optionally port).
* ``*.example.com`` - any subdomain at any depth, but not ``example.com`` itself.
* ``https://app.example.com/api/`` - URL prefix: same scheme, host and port and
  a path under the prefix. A URL prefix does *not* put the whole host in scope.

Hostnames are never resolved; a hostname is only in scope if listed by name.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from .targets import DEFAULT_PORTS, Target, is_hostname, normalize_host, parse_url

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ScopeError(Exception):
    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass(frozen=True)
class Rule:
    """One parsed scope entry."""

    raw: str
    kind: str  # "net" | "host" | "wildcard" | "url"
    network: IPNetwork | None = None
    host: str | None = None  # exact host, wildcard suffix (without "*."), or URL host
    port: int | None = None
    scheme: str | None = None
    path: str | None = None


@dataclass(frozen=True)
class ScopeResult:
    target: Target
    allowed: bool
    code: str  # "in_scope" | "excluded" | "out_of_scope" | "unparseable"
    rule: str | None = None

    @property
    def reason(self) -> str:
        if self.code == "excluded":
            return f"target {self.target} is excluded by scope rule {self.rule!r}"
        if self.code == "unparseable":
            return f"target {self.target.raw!r} could not be parsed"
        if self.code == "out_of_scope":
            return f"target {self.target} is not in scope"
        return f"target {self.target} is in scope ({self.rule})"


def parse_rule(entry: str) -> Rule:
    raw = entry.strip()
    text = raw.lower()
    if "://" in text:
        t = parse_url(raw)
        if t is None or t.host is None:
            raise ValueError(f"URL scope entry has no host: {raw!r}")
        path = t.path or "/"
        return Rule(raw=raw, kind="url", host=t.host, port=t.port, scheme=t.scheme, path=path)
    try:
        return Rule(raw=raw, kind="net", network=ipaddress.ip_network(text, strict=False))
    except ValueError:
        pass
    if text.startswith("[") and "]" in text:  # [v6]:port
        host, _, rest = text[1:].partition("]")
        port = _parse_port(rest[1:]) if rest.startswith(":") else None
        ipaddress.ip_address(host)  # raises ValueError if invalid
        return Rule(raw=raw, kind="host", host=normalize_host(host), port=port)
    host, port = text, None
    if text.count(":") == 1:
        host, _, p = text.partition(":")
        port = _parse_port(p)
    if host.startswith("*."):
        suffix = host[2:].rstrip(".")
        if not is_hostname(suffix, lenient=True) or "*" in suffix:
            raise ValueError(f"invalid wildcard host: {raw!r}")
        return Rule(raw=raw, kind="wildcard", host=suffix, port=port)
    try:
        ip = ipaddress.ip_address(host)
        return Rule(raw=raw, kind="host", host=ip.compressed, port=port)
    except ValueError:
        pass
    if not is_hostname(host, lenient=True):
        raise ValueError(f"not a CIDR, IP, hostname, wildcard or URL: {raw!r}")
    return Rule(raw=raw, kind="host", host=normalize_host(host), port=port)


def _parse_port(text: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"invalid port: {text!r}")
    return int(text)


class Scope:
    def __init__(self, include: Iterable[str], exclude: Iterable[str] = (), *,
                 require_target: bool = True, ignore_targets: Iterable[str] = ()) -> None:
        errors: list[str] = []
        self.include = self._parse_all(include, "scope.include", errors)
        self.exclude = self._parse_all(exclude, "scope.exclude", errors)
        self.require_target = require_target
        self.ignore_targets = tuple(p.lower() for p in ignore_targets)
        if errors:
            raise ScopeError(errors)

    @staticmethod
    def _parse_all(entries: Iterable[str], path: str, errors: list[str]) -> tuple[Rule, ...]:
        rules: list[Rule] = []
        for i, entry in enumerate(entries):
            try:
                rules.append(parse_rule(entry))
            except ValueError as exc:
                errors.append(f"{path}[{i}]: {exc}")
        return tuple(rules)

    def ignored(self, target: Target) -> bool:
        candidates = {target.raw.lower(), str(target).lower(), (target.host or "").lower()}
        return any(fnmatch.fnmatchcase(c, pat) for pat in self.ignore_targets for c in candidates)

    def check(self, target: Target) -> ScopeResult:
        if target.kind == "url" and target.host is None:
            return ScopeResult(target, False, "unparseable")
        for rule in self.exclude:
            if _overlaps(rule, target):
                return ScopeResult(target, False, "excluded", rule.raw)
        for rule in self.include:
            if _covers(rule, target):
                return ScopeResult(target, True, "in_scope", rule.raw)
        return ScopeResult(target, False, "out_of_scope")

    def check_all(self, targets: Sequence[Target]) -> list[ScopeResult]:
        return [self.check(t) for t in targets if not self.ignored(t)]

    def describe(self) -> dict[str, list[str]]:
        return {"include": [r.raw for r in self.include], "exclude": [r.raw for r in self.exclude]}


# --------------------------------------------------------------------------- matching


def _target_port(target: Target) -> int | None:
    if target.port is not None:
        return target.port
    if target.scheme:
        return DEFAULT_PORTS.get(target.scheme)
    return None


def _port_ok(rule: Rule, target: Target) -> bool:
    return rule.port is None or rule.port == _target_port(target)


def _host_under(host: str, suffix: str) -> bool:
    return host.endswith("." + suffix)


def _path_under(path: str, prefix: str) -> bool:
    if prefix in ("", "/"):
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def _ip_span(target: Target) -> tuple[IPAddress, IPAddress] | None:
    if target.kind == "network":
        net = target.network
        assert net is not None
        return net.network_address, net.broadcast_address
    if target.kind == "range":
        return target.ip_range
    ip = target.ip
    if ip is not None:
        return ip, ip
    return None


def _covers(rule: Rule, target: Target) -> bool:
    """Does an include rule fully cover the target?"""
    if rule.kind == "url":
        if target.kind != "url" or target.host != rule.host or target.scheme != rule.scheme:
            return False
        return _target_port(target) == rule.port and _path_under(target.path or "/", rule.path or "/")

    span = _ip_span(target)
    if rule.kind == "net":
        if span is None:
            return False
        net = rule.network
        assert net is not None
        first, last = span
        return first.version == net.version and first in net and last in net

    if target.host is None:
        return False
    host = target.host
    if rule.kind == "host":
        return target.kind in ("host", "url", "ip") and host == rule.host and _port_ok(rule, target)
    if rule.kind == "wildcard":
        assert rule.host is not None
        if host.startswith("*."):
            inner = host[2:]
            return (inner == rule.host or _host_under(inner, rule.host)) and _port_ok(rule, target)
        return target.ip is None and _host_under(host, rule.host) and _port_ok(rule, target)
    return False


def _overlaps(rule: Rule, target: Target) -> bool:
    """Does an exclude rule touch any part of the target?"""
    if rule.kind == "url":
        if target.kind == "url":
            return (target.host == rule.host and target.scheme == rule.scheme
                    and _target_port(target) == rule.port
                    and _path_under(target.path or "/", rule.path or "/"))
        return False  # a URL exclusion only excludes URLs under it

    span = _ip_span(target)
    if rule.kind == "net":
        if span is None:
            return False
        net = rule.network
        assert net is not None
        first, last = span
        if first.version != net.version:
            return False
        return not (last < net.network_address or first > net.broadcast_address)

    if target.host is None:
        return False
    host = target.host
    if rule.kind == "host":
        assert rule.host is not None
        if host.startswith("*."):
            inner = host[2:]
            return rule.host == inner or _host_under(rule.host, inner)
        if span is not None and target.kind in ("network", "range"):
            try:
                ip = ipaddress.ip_address(rule.host)
            except ValueError:
                return False
            first, last = span
            return ip.version == first.version and first <= ip <= last
        return host == rule.host and _port_ok(rule, target)
    if rule.kind == "wildcard":
        assert rule.host is not None
        if host.startswith("*."):
            inner = host[2:]
            return (inner == rule.host or _host_under(inner, rule.host)
                    or _host_under(rule.host, inner))
        return target.ip is None and _host_under(host, rule.host) and _port_ok(rule, target)
    return False
