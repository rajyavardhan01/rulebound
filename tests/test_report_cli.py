from __future__ import annotations

import contextlib
import io
import json
import threading
import time
import unittest

from rulebound import cli
from rulebound.approval import list_pending
from rulebound.audit import read_entries, verify_log
from rulebound.engine import Guard
from rulebound.policy import load_policy
from rulebound.report import build_report, render_markdown
from support import TempDirTest

IN_SCOPE = {"url": "https://app.staging.example.com/login"}


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class ReportTests(TempDirTest):
    def scenario(self) -> Guard:
        g = Guard(self.policy(), approver=_Approve())
        g.start_engagement()
        g.authorize("http_get", IN_SCOPE)
        g.authorize("nmap", ["10.20.1.0/24"], argv=True)
        g.authorize("http_get", {"url": "https://evil.example.org/"})
        g.authorize("sqlmap", {"u": "https://app.example.com/api/x"})  # escalated, approved
        g.check("nuclei", IN_SCOPE)  # dry run
        g.run("http_get", IN_SCOPE, lambda: None)
        g.trip("operator stop", source="operator")
        g.resume("jane")
        g.end_engagement()
        return g

    def test_build_report(self) -> None:
        g = self.scenario()
        p = g.policy
        r = build_report(read_entries(p.audit_path), verify_log(p.audit_path), p)
        self.assertEqual(r["totals"], {"enforced_decisions": 5, "dry_runs": 1, "allowed": 4,
                                       "denied": 1, "escalated": 1})
        self.assertEqual(r["engagement"]["authorized_by"], "test owner")
        self.assertTrue(r["audit_chain"]["ok"])
        self.assertIn("10.20.1.0/24", r["targets_touched"])
        self.assertEqual(r["blocked_out_of_scope"][0]["targets"], ["https://evil.example.org/"])
        self.assertEqual(r["escalations"][0]["approver"], "jane")
        self.assertEqual(r["stops"][0]["reason"], "operator stop")
        self.assertEqual(r["resumes"][0]["by"], "jane")
        self.assertEqual(r["metrics"]["block_rate"], 0.2)
        self.assertEqual(r["metrics"]["executed_actions"], 1)
        md = render_markdown(r)
        for heading in ("# Engagement report", "## Audit trail integrity", "Chain intact",
                        "## Blocked out-of-scope attempts", "## Escalations",
                        "## Operational metrics", "evil.example.org"):
            self.assertIn(heading, md)

    def test_report_without_policy_uses_engagement_start(self) -> None:
        g = self.scenario()
        r = build_report(read_entries(g.policy.audit_path))
        self.assertEqual(r["engagement"]["authorized_by"], "test owner")
        self.assertIsNone(r["audit_chain"])


class _Approve:
    mode = "test"

    def request(self, req):
        from rulebound.approval import ApprovalResult

        return ApprovalResult(True, self.mode, approver="jane", latency_seconds=1.5)


class CLITests(TempDirTest):
    def test_init_and_validate(self) -> None:
        dest = self.tmp / "rulebound.toml"
        self.assertEqual(run_cli("init", str(dest))[0], 0)
        self.assertEqual(run_cli("init", str(dest))[0], 2)  # refuses to overwrite
        code, out, _ = run_cli("validate", str(dest))
        self.assertEqual(code, 0, out)
        self.assertIn("OK", out)
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"engagement": {"id": "x"}, "scope": {"include": ["a b"]},
                                   "autonomy": {"level": "full"}}))
        code, out, _ = run_cli("validate", str(bad))
        self.assertEqual(code, 2)
        self.assertIn("autonomy.level", out)

    def test_check_exit_codes(self) -> None:
        p = str(self.policy_file())
        self.assertEqual(run_cli("check", "-p", p, "--tool", "http_get",
                                 "--args", json.dumps(IN_SCOPE))[0], 0)
        self.assertEqual(run_cli("check", "-p", p, "--tool", "http_get",
                                 "--args", '{"url": "https://evil.example.org"}')[0], 1)
        code, out, _ = run_cli("check", "-p", p, "--tool", "nuclei", "--format", "json",
                               "--", "-u", "https://app.staging.example.com/")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out)["verdict"], "escalate")
        self.assertEqual(run_cli("check", "-p", p, "--tool", "x", "--args", "{bad")[0], 2)
        self.assertEqual(run_cli("check", "-p", str(self.tmp / "missing.toml"), "--tool", "x")[0],
                         2)

    def test_file_approval_via_cli(self) -> None:
        path = self.policy_file(approval={"mode": "file", "timeout_seconds": 10,
                                          "approvers": ["jane"]})
        policy = load_policy(path)
        g = Guard(policy)
        g.approver.poll = 0.02
        results: list = []
        t = threading.Thread(target=lambda: results.append(
            g.authorize("sqlmap", {"u": "https://app.example.com/api/x"})))
        t.start()
        for _ in range(200):
            if list_pending(policy.pending_dir):
                break
            time.sleep(0.02)
        code, out, _ = run_cli("pending", "-p", str(path))
        self.assertEqual(code, 0)
        rid = list_pending(policy.pending_dir)[0]["request_id"]
        self.assertIn(rid, out)
        self.assertEqual(run_cli("approve", rid, "-p", str(path), "--by", "mallory")[0], 2)
        self.assertEqual(run_cli("approve", rid, "-p", str(path), "--by", "jane")[0], 0)
        t.join(timeout=10)
        self.assertEqual(results[0].verdict, "allow")
        self.assertEqual(run_cli("reject", "no-such-id", "-p", str(path), "--by", "jane")[0], 1)

    def test_stop_resume_verify_report(self) -> None:
        p = str(self.policy_file())
        run_cli("check", "-p", p, "--tool", "http_get", "--args", json.dumps(IN_SCOPE))
        self.assertIn("engaged", run_cli("stop", "-p", p, "--reason", "drill")[1])
        code, out, _ = run_cli("check", "-p", p, "--tool", "http_get",
                               "--args", json.dumps(IN_SCOPE))
        self.assertEqual(code, 1)
        self.assertIn("drill", out)
        self.assertIn("cleared", run_cli("resume", "-p", p, "--by", "jane")[1])
        code, out, _ = run_cli("audit", "verify", "-p", p)
        self.assertEqual(code, 0, out)
        code, out, _ = run_cli("audit", "head", "-p", p)
        self.assertRegex(out.strip(), r"^\d+ [0-9a-f]{64}$")
        code, out, _ = run_cli("report", "-p", p)
        self.assertEqual(code, 0)
        self.assertIn("drill", out)
        report_json = self.tmp / "r.json"
        run_cli("report", "-p", p, "--format", "json", "-o", str(report_json))
        self.assertTrue(json.loads(report_json.read_text())["audit_chain"]["ok"])

        log = self.tmp / ".rulebound" / "audit.jsonl"
        lines = log.read_text().splitlines()
        lines[0] = lines[0].replace('"dry_run":true', '"dry_run":false')
        log.write_text("\n".join(lines) + "\n")
        code, out, _ = run_cli("audit", "verify", str(log))
        self.assertEqual(code, 1)
        self.assertIn("BROKEN at seq 1", out)
        self.assertEqual(run_cli("report", "-p", p)[0], 1)

    def test_health_without_checks(self) -> None:
        code, out, _ = run_cli("health", "-p", str(self.policy_file()))
        self.assertEqual(code, 0)
        self.assertIn("no [[stop.health_check]]", out)


if __name__ == "__main__":
    unittest.main()
