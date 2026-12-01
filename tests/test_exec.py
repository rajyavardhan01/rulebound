from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import threading
import time
import unittest

from rulebound.engine import Guard
from rulebound.execwrap import EXIT_BLOCKED, EXIT_NOT_FOUND, run_exec
from support import ROOT, TempDirTest, subprocess_env

IN_SCOPE_URL = "https://app.staging.example.com/"


class ExecTests(TempDirTest):
    def guard(self, **sections) -> Guard:
        return Guard(self.policy(**sections))

    def test_allowed_command_runs_and_exit_code_propagates(self) -> None:
        g = self.guard()
        code = run_exec(g, [sys.executable, "-c", "import sys; sys.exit(3)", IN_SCOPE_URL])
        self.assertEqual(code, 3)
        result = [e for e in self.audit_entries(g.policy) if e["event"] == "action_result"][0]
        self.assertEqual((result["exit_code"], result["ok"]), (3, False))

    def test_blocked_command_never_runs(self) -> None:
        marker = self.tmp / "ran.txt"
        g = self.guard()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = run_exec(g, [sys.executable, "-c", f"open({str(marker)!r}, 'w')",
                                "https://evil.example.org/"])
        self.assertEqual(code, EXIT_BLOCKED)
        self.assertFalse(marker.exists())
        self.assertIn("not in scope", err.getvalue())

    def test_command_not_found(self) -> None:
        g = self.guard()
        with contextlib.redirect_stderr(io.StringIO()):
            code = run_exec(g, ["python-does-not-exist-xyz", IN_SCOPE_URL])
        self.assertEqual(code, EXIT_NOT_FOUND)

    def test_kill_switch_terminates_running_command(self) -> None:
        g = self.guard()
        threading.Timer(0.5, lambda: Guard(g.policy).trip("operator stop")).start()
        started = time.monotonic()
        with contextlib.redirect_stderr(io.StringIO()):
            code = run_exec(g, [sys.executable, "-c", "import time; time.sleep(30)", IN_SCOPE_URL],
                            grace_seconds=2)
        self.assertLess(time.monotonic() - started, 10)
        self.assertNotEqual(code, 0)
        result = [e for e in self.audit_entries(g.policy) if e["event"] == "action_result"][0]
        self.assertEqual(result["terminated"], "operator stop")

    def test_cli_exec_subprocess(self) -> None:
        policy = self.policy_file()
        ok = subprocess.run([sys.executable, "-m", "rulebound", "exec", "--policy", str(policy),
                             "--", sys.executable, "-c", "print('hello')", IN_SCOPE_URL],
                            capture_output=True, text=True, env=subprocess_env(), cwd=ROOT,
                            timeout=60)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("hello", ok.stdout)
        blocked = subprocess.run([sys.executable, "-m", "rulebound", "exec", "-p", str(policy),
                                  "--", "rm", "-rf", "/tmp/whatever", IN_SCOPE_URL],
                                 capture_output=True, text=True, env=subprocess_env(), cwd=ROOT,
                                 timeout=60)
        self.assertEqual(blocked.returncode, 126)
        self.assertIn("prohibited", blocked.stderr)


if __name__ == "__main__":
    unittest.main()
