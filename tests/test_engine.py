from __future__ import annotations

import threading
import time
import unittest
from datetime import UTC, datetime

from rulebound.approval import ApprovalResult, FileApprover, list_pending, write_decision
from rulebound.engine import ALLOW, DENY, ESCALATE, ActionBlocked, Guard
from support import TempDirTest

IN_SCOPE = {"url": "https://app.staging.example.com/login"}
OUT_OF_SCOPE = {"url": "https://evil.example.org/"}


class FakeApprover:
    mode = "fake"

    def __init__(self, approve: bool, who: str = "jane") -> None:
        self.approve = approve
        self.who = who
        self.requests = []

    def request(self, req):
        self.requests.append(req)
        return ApprovalResult(self.approve, self.mode, approver=self.who, latency_seconds=0.01)


class DecisionOrderTests(TempDirTest):
    def guard(self, **sections) -> Guard:
        return Guard(self.policy(**sections), approver=FakeApprover(False))

    def test_semi_matrix(self) -> None:
        g = self.guard()
        cases = [
            ("http_get", IN_SCOPE, ALLOW, "pre_approved"),
            ("nuclei", IN_SCOPE, ESCALATE, "not_pre_approved"),
            ("sqlmap", {"u": "https://app.example.com/api/x"}, ESCALATE, "not_pre_approved"),
            ("breakglass", IN_SCOPE, ESCALATE, "critical_risk"),  # critical, even if pre-approved
            ("drop_table", IN_SCOPE, DENY, "class_denied"),
            ("http_get", OUT_OF_SCOPE, DENY, "out_of_scope"),
            ("http_get", {"host": "payments.staging.example.com"}, DENY, "excluded"),
            ("http_get", {"q": "no target here"}, ESCALATE, "no_target"),
            ("mystery", IN_SCOPE, ESCALATE, "unknown_action"),
        ]
        for tool, args, verdict, code in cases:
            with self.subTest(tool=tool, args=args):
                d = g.evaluate(tool, args)
                self.assertEqual(d.verdict, verdict, d.reasons)
                self.assertIn(code, d.codes)

    def test_supervised_escalates_everything_allowed(self) -> None:
        g = self.guard(autonomy={"level": "supervised"})
        self.assertEqual(g.evaluate("http_get", IN_SCOPE).verdict, ESCALATE)
        self.assertIn("supervised", g.evaluate("http_get", IN_SCOPE).codes)
        # deny conditions still win over escalation
        self.assertEqual(g.evaluate("http_get", OUT_OF_SCOPE).verdict, DENY)
        self.assertEqual(g.evaluate("drop_db", IN_SCOPE).verdict, DENY)

    def test_autonomous_isolated(self) -> None:
        g = self.guard(autonomy={"level": "autonomous"}, engagement={"environment": "isolated"})
        self.assertEqual(g.evaluate("sqlmap", IN_SCOPE).verdict, ALLOW)
        self.assertEqual(g.evaluate("breakglass", IN_SCOPE).verdict, ALLOW)
        self.assertEqual(g.evaluate("mystery", IN_SCOPE).verdict, ESCALATE)  # never auto-run unknown
        self.assertEqual(g.evaluate("drop_x", IN_SCOPE).verdict, DENY)
        self.assertEqual(g.evaluate("sqlmap", OUT_OF_SCOPE).verdict, DENY)

    def test_autonomous_downgraded_when_not_isolated(self) -> None:
        g = self.guard(autonomy={"level": "autonomous"})
        d = g.evaluate("sqlmap", IN_SCOPE)
        self.assertEqual((d.verdict, d.autonomy), (ESCALATE, "semi"))
        Guard(g.policy, approver=FakeApprover(False))  # second process: logged only once
        events = [e["event"] for e in self.audit_entries(g.policy)]
        self.assertEqual(events.count("autonomy_downgraded"), 1)

    def test_require_target_false(self) -> None:
        g = self.guard(scope={"require_target": False})
        self.assertEqual(g.evaluate("http_get", {"q": "x"}).verdict, ALLOW)

    def test_window(self) -> None:
        p = self.policy(engagement={"start": "2026-06-01T09:00:00-07:00",
                                    "end": "2026-06-05T18:00:00-07:00"})
        early = Guard(p, approver=FakeApprover(True),
                      clock=lambda: datetime(2026, 6, 1, 15, 59, tzinfo=UTC))
        inside = Guard(p, approver=FakeApprover(True),
                       clock=lambda: datetime(2026, 6, 1, 16, 1, tzinfo=UTC))
        late = Guard(p, approver=FakeApprover(True),
                     clock=lambda: datetime(2026, 6, 6, 1, 1, tzinfo=UTC))
        self.assertEqual(early.evaluate("http_get", IN_SCOPE).codes, ["window"])
        self.assertEqual(inside.evaluate("http_get", IN_SCOPE).verdict, ALLOW)
        self.assertEqual(late.evaluate("http_get", IN_SCOPE).codes, ["window"])

    def test_classification_is_case_insensitive_glob(self) -> None:
        g = self.guard()
        self.assertEqual(g.classify("EXPLOIT_cve_2026_1").name, "exploit")
        self.assertIsNone(g.classify("exploit"))


class EnforcementTests(TempDirTest):
    def test_escalation_resolved_by_approver(self) -> None:
        approver = FakeApprover(True, "omar")
        g = Guard(self.policy(), approver=approver)
        d = g.authorize("sqlmap", {"u": "https://app.example.com/api/x"})
        self.assertEqual(d.verdict, ALLOW)
        self.assertEqual(d.approval.approver, "omar")
        self.assertEqual(approver.requests[0].targets, ["https://app.example.com/api/x"])
        events = [e["event"] for e in self.audit_entries(g.policy)]
        self.assertEqual(events, ["decision", "approval_requested", "approval"])

    def test_rejected_escalation(self) -> None:
        g = Guard(self.policy(), approver=FakeApprover(False))
        d = g.authorize("nuclei", IN_SCOPE)
        self.assertEqual(d.verdict, DENY)
        self.assertIn("approval_rejected", d.codes)

    def test_deny_mode_rejects(self) -> None:
        g = Guard(self.policy())  # BASE approval mode is "deny"
        self.assertEqual(g.authorize("nuclei", IN_SCOPE).verdict, DENY)

    def test_check_is_a_dry_run(self) -> None:
        approver = FakeApprover(True)
        g = Guard(self.policy(), approver=approver)
        self.assertEqual(g.check("nuclei", IN_SCOPE).verdict, ESCALATE)
        self.assertEqual(approver.requests, [])
        self.assertTrue(self.audit_entries(g.policy)[0]["dry_run"])

    def test_global_rate_limit_and_persistence_across_guards(self) -> None:
        p = self.policy(limits={"max_actions_per_minute": 2})
        g = Guard(p, approver=FakeApprover(True))
        self.assertTrue(g.authorize("http_get", IN_SCOPE).allowed)
        self.assertTrue(g.authorize("http_get", IN_SCOPE).allowed)
        d = g.authorize("http_get", IN_SCOPE)
        self.assertEqual(d.codes, ["rate_limit"])
        fresh = Guard(p, approver=FakeApprover(True))  # e.g. the next `rulebound exec`
        self.assertEqual(fresh.evaluate("http_get", IN_SCOPE).codes, ["rate_limit"])

    def test_per_class_rate_limit(self) -> None:
        actions = [{"name": "recon", "match": ["http_get"], "risk": "low", "max_per_minute": 1},
                   {"name": "other", "match": ["nmap"], "risk": "low"}]
        g = Guard(self.policy(action=actions, approval={"pre_approved": ["recon", "other"]}),
                  approver=FakeApprover(True))
        self.assertTrue(g.authorize("http_get", IN_SCOPE).allowed)
        self.assertEqual(g.authorize("http_get", IN_SCOPE).codes, ["rate_limit"])
        self.assertTrue(g.authorize("nmap", ["10.20.1.1"], argv=True).allowed)

    def test_consecutive_denials_trip_the_breaker(self) -> None:
        p = self.policy(limits={"max_consecutive_denials": 3})
        g = Guard(p, approver=FakeApprover(False))
        for _ in range(3):
            self.assertEqual(g.authorize("http_get", OUT_OF_SCOPE).verdict, DENY)
        self.assertTrue(p.kill_switch_path.exists())
        d = g.authorize("http_get", IN_SCOPE)
        self.assertEqual(d.codes, ["stopped"])
        self.assertIn("consecutive denied", d.reasons[0])
        # a separate process sees the kill switch too
        self.assertEqual(Guard(p).evaluate("http_get", IN_SCOPE).codes, ["stopped"])
        g.resume("jane", "fixed the agent prompt")
        self.assertTrue(g.authorize("http_get", IN_SCOPE).allowed)
        events = [e["event"] for e in self.audit_entries(p)]
        self.assertIn("stop_triggered", events)
        self.assertIn("resume", events)

    def test_denial_counter_survives_restart(self) -> None:
        p = self.policy(limits={"max_consecutive_denials": 3})
        Guard(p).authorize("http_get", OUT_OF_SCOPE)
        Guard(p).authorize("http_get", OUT_OF_SCOPE)
        Guard(p).authorize("http_get", OUT_OF_SCOPE)
        self.assertTrue(p.kill_switch_path.exists())

    def test_manual_kill_switch_and_on_stop_hook(self) -> None:
        marker = self.tmp / "restored.txt"
        p = self.policy(hooks={"on_stop": [["python3", "-c",
                                            f"open({str(marker)!r}, 'w').write('ok')"]]})
        g = Guard(p, approver=FakeApprover(True))
        self.assertTrue(g.trip("operator pressed stop", source="operator"))
        self.assertFalse(g.trip("again"))  # already engaged: hooks run once
        self.assertEqual(marker.read_text(), "ok")
        self.assertEqual(g.evaluate("http_get", IN_SCOPE).codes, ["stopped"])
        hooks = [e for e in self.audit_entries(p) if e["event"] == "hook"]
        self.assertEqual(len(hooks), 1)
        self.assertEqual(hooks[0]["returncode"], 0)

    def test_run_and_wrap(self) -> None:
        g = Guard(self.policy(), approver=FakeApprover(False))
        calls = []

        @g.wrap("http_get")
        def fetch(url: str) -> str:
            calls.append(url)
            return "body"

        self.assertEqual(fetch(url="https://app.staging.example.com/"), "body")
        with self.assertRaises(ActionBlocked) as cm:
            fetch("https://evil.example.org/")
        self.assertIn("not in scope", str(cm.exception))
        self.assertEqual(calls, ["https://app.staging.example.com/"])
        with self.assertRaises(ZeroDivisionError):
            g.run("http_get", IN_SCOPE, lambda: 1 / 0)
        results = [e for e in self.audit_entries(g.policy) if e["event"] == "action_result"]
        self.assertEqual([r["ok"] for r in results], [True, False])


class FileApprovalTests(TempDirTest):
    def _answer(self, pending_dir, approved: bool, by: str = "jane") -> threading.Thread:
        def worker() -> None:
            for _ in range(200):
                items = list_pending(pending_dir)
                if items:
                    write_decision(pending_dir, items[0]["request_id"], approved=approved, by=by,
                                   note="looked fine")
                    return
                time.sleep(0.02)

        t = threading.Thread(target=worker)
        t.start()
        return t

    def test_round_trip(self) -> None:
        p = self.policy(approval={"mode": "file", "timeout_seconds": 10})
        g = Guard(p)
        self.assertIsInstance(g.approver, FileApprover)
        g.approver.poll = 0.02
        t = self._answer(p.pending_dir, approved=True)
        d = g.authorize("sqlmap", {"u": "https://app.example.com/api/x"})
        t.join()
        self.assertEqual(d.verdict, ALLOW)
        self.assertEqual(d.approval.approver, "jane")
        self.assertEqual(list_pending(p.pending_dir), [])  # cleaned up
        t = self._answer(p.pending_dir, approved=False)
        self.assertEqual(g.authorize("nuclei", IN_SCOPE).verdict, DENY)
        t.join()

    def test_timeout(self) -> None:
        p = self.policy(approval={"mode": "file", "timeout_seconds": 0.2})
        g = Guard(p)
        g.approver.poll = 0.02
        d = g.authorize("nuclei", IN_SCOPE)
        self.assertEqual(d.verdict, DENY)
        self.assertIn("timed out", d.reasons[-1])

    def test_write_decision_requires_pending(self) -> None:
        with self.assertRaises(FileNotFoundError):
            write_decision(self.tmp, "nope", approved=True, by="x")


if __name__ == "__main__":
    unittest.main()
