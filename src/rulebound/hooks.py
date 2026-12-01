"""Engagement lifecycle hooks (e.g. snapshot before testing, restore on stop).

Hooks are argv lists executed without a shell, from the policy directory.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

OUTPUT_LIMIT = 2000


@dataclass
class HookResult:
    name: str
    argv: list[str]
    returncode: int | None
    duration_seconds: float
    stdout_tail: str = ""
    stderr_tail: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and self.error is None


def run_hooks(name: str, commands: Sequence[Sequence[str]], *, cwd: Path, timeout: float,
              audit: Callable[..., Any] | None = None) -> list[HookResult]:
    results: list[HookResult] = []
    for argv in commands:
        started = time.monotonic()
        result: HookResult
        try:
            proc = subprocess.run(list(argv), cwd=cwd, capture_output=True, text=True,
                                  timeout=timeout, check=False)
            result = HookResult(name, list(argv), proc.returncode, time.monotonic() - started,
                                proc.stdout[-OUTPUT_LIMIT:], proc.stderr[-OUTPUT_LIMIT:])
        except FileNotFoundError:
            result = HookResult(name, list(argv), None, time.monotonic() - started,
                                error="command not found")
        except subprocess.TimeoutExpired:
            result = HookResult(name, list(argv), None, time.monotonic() - started,
                                error=f"timed out after {timeout:g}s")
        except OSError as exc:
            result = HookResult(name, list(argv), None, time.monotonic() - started, error=str(exc))
        results.append(result)
        if audit is not None:
            audit("hook", hook=name, argv=result.argv, returncode=result.returncode,
                  duration_seconds=round(result.duration_seconds, 3), error=result.error,
                  stdout_tail=result.stdout_tail or None, stderr_tail=result.stderr_tail or None)
    return results
