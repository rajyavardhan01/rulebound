"""Heuristic extraction of network targets from tool arguments and command lines.

rulebound never resolves DNS. A target is whatever host, IP, network, IP range
or URL can be recognised syntactically in the arguments of an action. The
extractor is deliberately conservative about what it calls a hostname (the last
label must be a real top-level domain and must not look like a file extension),
because false positives fail safe (the action is denied as out of scope) while
false negatives are mitigated by ``scope.require_target``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ftps": 990,
                 "ssh": 22, "sftp": 22, "ldap": 389, "ldaps": 636, "smb": 445, "telnet": 23,
                 "rdp": 3389, "redis": 6379, "mysql": 3306, "postgres": 5432, "postgresql": 5432,
                 "mongodb": 27017, "mqtt": 1883, "amqp": 5672}

# Keys whose values are treated as hosts even when they are single-label names.
HOST_KEYS = {"host", "hostname", "hosts", "target", "targets", "domain", "domains", "server",
             "address", "addr", "ip", "ips", "rhost", "rhosts", "endpoint", "url", "urls", "uri"}

# Endings that are real TLDs but far more often file extensions in tool arguments.
FILE_EXTENSIONS = {
    "txt", "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg", "conf", "py", "pyc", "sh", "bash",
    "zsh", "ps1", "md", "rst", "csv", "tsv", "log", "xml", "html", "htm", "js", "mjs", "ts", "css",
    "pem", "key", "crt", "cer", "der", "p12", "pfx", "zip", "gz", "tgz", "tar", "bz2", "xz", "7z",
    "jpg", "jpeg", "png", "gif", "svg", "pdf", "doc", "docx", "xls", "xlsx", "exe", "dll", "so",
    "dylib", "bin", "pkl", "pt", "pth", "onnx", "db", "sqlite", "sql", "lock", "rb", "go", "rs",
    "java", "jar", "class", "c", "h", "cc", "cpp", "hpp", "out", "err", "bak", "tmp", "swp",
    "pcap", "pcapng", "nse", "rc", "mov", "mp4", "mp3", "wav", "run",
}
SPECIAL_SUFFIXES = {"localhost", "local", "internal", "test", "example", "invalid", "lan", "home",
                    "corp", "intranet", "arpa"}

_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s'\"<>`]+")
_SPLIT_RE = re.compile(r"[\s,;|'\"`<>{}=]+")
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})*$")
_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_STAR_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\*$")
_HOSTPORT_RE = re.compile(r"^(?P<host>[^:\[\]/]+):(?P<port>\d{1,5})$")
_V6PORT_RE = re.compile(r"^\[(?P<host>[0-9a-fA-F:.]+)\](?::(?P<port>\d{1,5}))?$")


@lru_cache(maxsize=1)
def known_tlds() -> frozenset[str]:
    text = resources.files("rulebound").joinpath("data/tlds.txt").read_text(encoding="utf-8")
    return frozenset(line.strip() for line in text.splitlines()
                     if line.strip() and not line.startswith("#"))


@dataclass(frozen=True)
class Target:
    """A network target recognised in action arguments.

    kind is one of ``url``, ``host``, ``ip``, ``network`` or ``range``.
    For ``range`` targets ``host`` holds ``"first-last"``.
    """

    kind: str
    raw: str
    host: str | None = None
    port: int | None = None
    scheme: str | None = None
    path: str | None = None

    def __str__(self) -> str:
        if self.kind == "url":
            return self.raw
        if self.port is not None:
            host = f"[{self.host}]" if self.host and ":" in self.host else self.host
            return f"{host}:{self.port}"
        return self.host or self.raw

    @property
    def ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        if self.host is None or self.kind in ("network", "range"):
            return None
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        if self.kind == "network" and self.host:
            return ipaddress.ip_network(self.host, strict=False)
        return None

    @property
    def ip_range(self) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address] | None:
        if self.kind == "range" and self.host:
            first, last = self.host.split("-")
            return ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
        return None

    @property
    def is_hostname(self) -> bool:
        return self.host is not None and self.kind in ("host", "url") and self.ip is None


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def is_hostname(name: str, *, lenient: bool = False) -> bool:
    """True if *name* looks like a DNS hostname (optionally a ``*.`` wildcard)."""
    name = name.lower().rstrip(".")
    if not name or len(name) > 253 or not _HOST_RE.match(name):
        return False
    labels = name.split(".")
    if labels[0] == "*":
        labels = labels[1:]
        if len(labels) < 2:
            return False
    if len(labels) == 1:
        return lenient or labels[0] == "localhost"
    tld = labels[-1]
    if tld.isdigit():
        return False
    if tld in SPECIAL_SUFFIXES:
        return True
    if not lenient and tld in FILE_EXTENSIONS:
        return False
    return tld in known_tlds() or (lenient and tld.isalpha())


def parse_url(text: str) -> Target | None:
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError:
        # Looks like a URL but cannot be parsed: keep it so that scope checks fail safe.
        return Target(kind="url", raw=text)
    scheme = parts.scheme.lower()
    if not host:
        return None  # file:///, data: and similar have no network host
    if port is None:
        port = DEFAULT_PORTS.get(scheme)
    return Target(kind="url", raw=text, host=normalize_host(host), port=port, scheme=scheme,
                  path=parts.path or "/")


def parse_token(token: str, *, hint: bool = False, argv: bool = False) -> Target | None:
    """Classify a single whitespace-free token, or return ``None``."""
    tok = token.strip().strip("\"'`,;")
    m = _V6PORT_RE.match(tok)
    if m:
        try:
            ip = ipaddress.ip_address(m.group("host"))
        except ValueError:
            return None
        port = int(m.group("port")) if m.group("port") else None
        return Target(kind="ip", raw=token, host=ip.compressed, port=port)
    tok = tok.strip(".,;:!?)]}>\"'`").lstrip("([{<\"'`")
    if not tok or len(tok) > 300 or "\\" in tok:
        return None
    if tok.startswith("-"):
        return None  # command-line flag
    if "://" in tok:
        return parse_url(tok)

    if "@" in tok:  # user@host (ssh/scp) vs e-mail address
        host_part = tok.rsplit("@", 1)[1].split(":", 1)[0].split("/", 1)[0]
        inner = parse_token(host_part, hint=hint)
        if inner is None:
            return None
        if inner.kind == "ip" or argv:
            return inner
        return None

    try:
        ip = ipaddress.ip_address(tok)
        return Target(kind="ip", raw=token, host=ip.compressed)
    except ValueError:
        pass

    if "/" in tok:
        try:
            net = ipaddress.ip_network(tok, strict=False)
            return Target(kind="network", raw=token, host=net.compressed)
        except ValueError:
            pass
        if tok.startswith(("/", ".", "~")):
            return None  # filesystem path
        head, _, rest = tok.partition("/")
        inner = parse_token(head, hint=hint)
        if inner is not None and inner.kind in ("host", "ip"):
            return Target(kind=inner.kind, raw=token, host=inner.host, port=inner.port,
                          path="/" + rest)
        return None

    m = _RANGE_RE.match(tok)
    if m:
        prefix, lo, hi = m.group(1), int(m.group(2)), int(m.group(3))
        try:
            first = ipaddress.IPv4Address(f"{prefix}{lo}")
            last = ipaddress.IPv4Address(f"{prefix}{hi}")
        except ValueError:
            return None
        if last < first:
            first, last = last, first
        return Target(kind="range", raw=token, host=f"{first}-{last}")
    m = _STAR_RE.match(tok)
    if m:
        try:
            first = ipaddress.IPv4Address(f"{m.group(1)}.0")
        except ValueError:
            return None
        return Target(kind="range", raw=token, host=f"{first}-{m.group(1)}.255")

    m = _HOSTPORT_RE.match(tok)
    if m:
        port = int(m.group("port"))
        inner = parse_token(m.group("host"), hint=hint)
        if inner is not None and inner.kind in ("host", "ip") and 0 < port < 65536:
            return Target(kind=inner.kind, raw=token, host=inner.host, port=port)
        return None

    if is_hostname(tok, lenient=hint):
        return Target(kind="host", raw=token, host=normalize_host(tok))
    return None


def _targets_in_string(text: str, *, hint: bool, argv: bool) -> Iterator[Target]:
    remainder = text
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:!?)]}")
        t = parse_url(url)
        if t is not None:
            yield t
        remainder = remainder.replace(m.group(0), " ")
    for token in _SPLIT_RE.split(remainder):
        if token:
            t = parse_token(token, hint=hint, argv=argv)
            if t is not None:
                yield t


def extract_targets(args: Any, *, argv: bool = False) -> list[Target]:
    """Return the distinct targets found anywhere inside *args*.

    *args* may be any JSON-like value. When *argv* is true the value is treated
    as a command line (``user@host`` tokens are hosts, not e-mail addresses).
    """
    found: dict[tuple[str, str | None, int | None, str | None], Target] = {}

    def add(t: Target) -> None:
        key = (t.kind, t.host or t.raw, t.port, t.path if t.kind == "url" else None)
        found.setdefault(key, t)

    def walk(value: Any, hint: bool) -> None:
        if isinstance(value, str):
            for t in _targets_in_string(value, hint=hint, argv=argv):
                add(t)
        elif isinstance(value, dict):
            for k, v in value.items():
                walk(v, hint=isinstance(k, str) and k.lower() in HOST_KEYS)
        elif isinstance(value, list | tuple | set | frozenset):
            for v in value:
                walk(v, hint)

    walk(args, False)
    return list(found.values())
