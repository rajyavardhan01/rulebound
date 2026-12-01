"""``rulebound exec``: authorize a command line, run it, and stop it if the engagement stops."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Sequence

from .engine import Guard
from .health import HealthMonitor

EXIT_BLOCKED = 126
EXIT_NOT_FOUND = 127


def run_exec(guard: Guard, argv: Sequence[str], *, tool: str | None = None,
             monitor_health: bool = True, poll_interval: float = 0.2,
             grace_seconds: float = 5.0) -> int:
    if not argv:
        print("rulebound: exec needs a command after --", file=sys.stderr)
        return 2
    name = tool or os.path.basename(argv[0])
    decision = guard.authorize(name, list(argv[1:]), argv=True)
    if not decision.allowed:
        print(f"rulebound: blocked {name}: " + "; ".join(decision.reasons), file=sys.stderr)
        return EXIT_BLOCKED

    monitor: HealthMonitor | None = None
    if monitor_health and guard.policy.stop.health_checks:
        monitor = HealthMonitor(guard.policy.stop.health_checks,
                                lambda reason: guard.trip(reason, source="health-monitor")).start()
    started = time.monotonic()
    stopped_by: str | None = None
    try:
        try:
            proc = subprocess.Popen(list(argv))
        except FileNotFoundError:
            guard.audit("action_result", request_id=decision.request_id, tool=name, ok=False,
                        exit_code=EXIT_NOT_FOUND, error="command not found")
            print(f"rulebound: command not found: {argv[0]}", file=sys.stderr)
            return EXIT_NOT_FOUND
        while True:
            try:
                code = proc.wait(timeout=poll_interval)
                break
            except subprocess.TimeoutExpired:
                reason = guard.stopped()
                if reason and stopped_by is None:
                    stopped_by = reason
                    print(f"rulebound: engagement stopped ({reason}); terminating {name}",
                          file=sys.stderr)
                    proc.terminate()
                    try:
                        code = proc.wait(timeout=grace_seconds)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        code = proc.wait()
                    break
            except KeyboardInterrupt:
                proc.terminate()
                code = proc.wait()
                stopped_by = "interrupted by operator"
                break
    finally:
        if monitor is not None:
            monitor.stop()
    guard.audit("action_result", request_id=decision.request_id, tool=name, ok=code == 0,
                exit_code=code, duration_seconds=round(time.monotonic() - started, 3),
                terminated=stopped_by)
    return code
