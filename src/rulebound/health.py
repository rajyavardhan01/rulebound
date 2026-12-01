"""Target health monitoring that suspends the engagement when systems degrade."""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

from .policy import HealthCheck

Opener = Callable[..., object]


@dataclass
class ProbeResult:
    url: str
    ok: bool
    latency_ms: float
    status: int | None
    detail: str


def probe(check: HealthCheck, opener: Opener = urllib.request.urlopen) -> ProbeResult:
    """One GET request. Healthy = HTTP status < 400 within the latency budget."""
    started = time.monotonic()
    status: int | None = None
    try:
        req = urllib.request.Request(check.url, method="GET",
                                     headers={"User-Agent": "rulebound-health/0.1"})
        resp = opener(req, timeout=check.timeout_seconds)
        try:
            status = int(getattr(resp, "status", None) or resp.getcode())  # type: ignore[attr-defined]
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()
        latency = (time.monotonic() - started) * 1000
    except urllib.error.HTTPError as exc:
        latency = (time.monotonic() - started) * 1000
        exc.close()
        return ProbeResult(check.url, False, latency, exc.code, f"HTTP {exc.code}")
    except Exception as exc:  # noqa: BLE001 - URLError, timeouts, connection resets...
        latency = (time.monotonic() - started) * 1000
        return ProbeResult(check.url, False, latency, None, f"{type(exc).__name__}: {exc}")
    if status >= 400:
        return ProbeResult(check.url, False, latency, status, f"HTTP {status}")
    if check.max_latency_ms is not None and latency > check.max_latency_ms:
        return ProbeResult(check.url, False, latency, status,
                           f"latency {latency:.0f}ms > {check.max_latency_ms:.0f}ms")
    return ProbeResult(check.url, True, latency, status, f"HTTP {status} in {latency:.0f}ms")


class HealthMonitor:
    """Polls every health check on its own interval in a daemon thread.

    A slow response counts as a failure. After ``max_failures`` consecutive
    failures of any check, ``on_trip(reason)`` is called once and polling stops.
    """

    def __init__(self, checks: tuple[HealthCheck, ...], on_trip: Callable[[str], None], *,
                 opener: Opener = urllib.request.urlopen,
                 on_probe: Callable[[ProbeResult], None] | None = None) -> None:
        self.checks = checks
        self.on_trip = on_trip
        self.opener = opener
        self.on_probe = on_probe
        self.failures = {c.url: 0 for c in checks}
        self.tripped: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def poll_once(self, check: HealthCheck) -> ProbeResult:
        result = probe(check, self.opener)
        if self.on_probe:
            self.on_probe(result)
        if result.ok:
            self.failures[check.url] = 0
        else:
            self.failures[check.url] += 1
            if self.failures[check.url] >= check.max_failures and self.tripped is None:
                self.tripped = (f"health check {check.url} failed {self.failures[check.url]} "
                                f"time(s) in a row ({result.detail})")
                self.on_trip(self.tripped)
        return result

    def _run(self) -> None:
        due = {c.url: 0.0 for c in self.checks}
        while not self._stop.is_set() and self.tripped is None:
            now = time.monotonic()
            for check in self.checks:
                if now >= due[check.url]:
                    self.poll_once(check)
                    due[check.url] = time.monotonic() + check.interval_seconds
                    if self.tripped is not None:
                        return
            wait = max(0.05, min(due.values()) - time.monotonic())
            self._stop.wait(wait)

    def start(self) -> HealthMonitor:
        if self.checks and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="rulebound-health", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
