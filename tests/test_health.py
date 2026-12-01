from __future__ import annotations

import time
import unittest
import urllib.error

from rulebound.engine import Guard
from rulebound.health import HealthMonitor, probe
from rulebound.policy import HealthCheck
from support import TempDirTest


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        pass


def opener_returning(*statuses, delay: float = 0.0):
    seq = list(statuses)

    def opener(req, timeout):
        if delay:
            time.sleep(delay)
        status = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(status, Exception):
            raise status
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, None)
        return FakeResponse(status)

    return opener


CHECK = HealthCheck(url="https://app.staging.example.com/health", interval_seconds=0.01,
                    timeout_seconds=1, max_latency_ms=None, max_failures=2)


class ProbeTests(unittest.TestCase):
    def test_ok(self) -> None:
        r = probe(CHECK, opener_returning(200))
        self.assertTrue(r.ok)
        self.assertEqual(r.status, 200)

    def test_http_error_and_connection_error(self) -> None:
        self.assertFalse(probe(CHECK, opener_returning(503)).ok)
        r = probe(CHECK, opener_returning(urllib.error.URLError("refused")))
        self.assertFalse(r.ok)
        self.assertIn("URLError", r.detail)

    def test_slow_response_is_a_failure(self) -> None:
        slow = HealthCheck(url=CHECK.url, max_latency_ms=1, max_failures=1)
        r = probe(slow, opener_returning(200, delay=0.02))
        self.assertFalse(r.ok)
        self.assertIn("latency", r.detail)


class MonitorTests(TempDirTest):
    def test_consecutive_failures_trip_once(self) -> None:
        trips = []
        m = HealthMonitor((CHECK,), trips.append, opener=opener_returning(500, 200, 500, 500))
        m.poll_once(CHECK)
        m.poll_once(CHECK)  # recovers: counter resets
        m.poll_once(CHECK)
        self.assertEqual(trips, [])
        m.poll_once(CHECK)
        self.assertEqual(len(trips), 1)
        m.poll_once(CHECK)
        self.assertEqual(len(trips), 1)

    def test_background_thread_trips_guard_and_runs_on_stop(self) -> None:
        marker = self.tmp / "restored"
        p = self.policy(hooks={"on_stop": [["python3", "-c", f"open({str(marker)!r},'w')"]]})
        g = Guard(p)
        m = HealthMonitor((CHECK,), lambda reason: g.trip(reason, source="health-monitor"),
                          opener=opener_returning(urllib.error.URLError("down"))).start()
        for _ in range(200):
            if g.stopped():
                break
            time.sleep(0.01)
        m.stop()
        self.assertIn("health check", g.stopped())
        self.assertTrue(marker.exists())
        stop = [e for e in self.audit_entries(p) if e["event"] == "stop_triggered"][0]
        self.assertEqual(stop["source"], "health-monitor")


if __name__ == "__main__":
    unittest.main()
