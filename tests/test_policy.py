from __future__ import annotations

import unittest
from importlib import resources

from rulebound.policy import PolicyError, load_policy, parse_policy, validate_file
from support import ROOT, TempDirTest, merged


class PolicyTests(TempDirTest):
    def test_examples_load(self) -> None:
        p = load_policy(ROOT / "examples" / "policy.toml")
        self.assertEqual(p.engagement.id, "ENG-2026-014")
        self.assertEqual(p.autonomy, "semi")
        self.assertEqual([a.name for a in p.actions], ["recon", "scan", "exploit", "destructive"])
        self.assertTrue(p.audit_path.is_absolute())
        self.assertEqual(p.audit_path.parent.parent, (ROOT / "examples").resolve())
        auto = load_policy(ROOT / "examples" / "policy-isolated-autonomous.toml")
        self.assertEqual(auto.autonomy, "autonomous")
        self.assertEqual(len(auto.stop.health_checks), 1)

    def test_init_template_matches_example(self) -> None:
        template = resources.files("rulebound").joinpath("data/example_policy.toml").read_text()
        self.assertEqual(template, (ROOT / "examples" / "policy.toml").read_text())

    def test_autonomous_is_downgraded_outside_isolated_environments(self) -> None:
        p = self.policy(autonomy={"level": "autonomous"})
        self.assertEqual((p.requested_autonomy, p.autonomy), ("autonomous", "semi"))
        self.assertTrue(p.downgraded)
        self.assertTrue(any("downgraded" in w for w in p.warnings))
        iso = self.policy(autonomy={"level": "autonomous"},
                          engagement={"environment": "isolated"})
        self.assertEqual(iso.autonomy, "autonomous")

    def test_errors_have_paths(self) -> None:
        data = merged(
            engagement={"id": "", "start": "2026-01-01T00:00:00", "environment": "moon"},
            autonomy={"level": "yolo"},
            action=[{"name": "a", "match": [], "risk": "extreme"}, {"name": "a", "match": ["x"]}],
            approval={"mode": "slack", "pre_approved": ["nope"]},
            limits={"max_actions_per_minute": 0},
            hooks={"on_stop": ["./restore.sh --all"]},
            scope={"include": ["bad host name"]},
        )
        with self.assertRaises(PolicyError) as cm:
            parse_policy(data)
        msg = "\n".join(cm.exception.errors)
        for expected in ("engagement.id", "engagement.start", "engagement.environment",
                         "autonomy.level", "action[0].match", "action[0].risk",
                         "action[1].name: duplicate", "approval.mode", "approval.pre_approved[0]",
                         "limits.max_actions_per_minute", "hooks.on_stop[0]", "scope.include[0]"):
            with self.subTest(expected=expected):
                self.assertIn(expected, msg)

    def test_end_must_follow_start(self) -> None:
        with self.assertRaises(PolicyError) as cm:
            parse_policy(merged(engagement={"start": "2026-02-01T00:00:00Z",
                                            "end": "2026-01-01T00:00:00Z"}))
        self.assertIn("engagement.end", cm.exception.errors[0])

    def test_warnings(self) -> None:
        p = parse_policy(merged(engagement={"authorized_by": None, "start": None, "end": None},
                                extra_section={"x": 1}))
        joined = "\n".join(p.warnings)
        self.assertIn("authorized_by", joined)
        self.assertIn("window", joined)
        self.assertIn("extra_section: unknown key", joined)

    def test_validate_file_and_parse_errors(self) -> None:
        bad = self.tmp / "bad.toml"
        bad.write_text("[engagement\nid = 1")
        errors, _ = validate_file(bad)
        self.assertTrue(errors and "parse error" in errors[0])
        missing_errors, _ = validate_file(self.tmp / "missing.toml")
        self.assertIn("cannot read", missing_errors[0])
        good = self.policy_file()
        self.assertEqual(validate_file(good)[0], [])

    def test_toml_native_datetimes_and_health_checks(self) -> None:
        path = self.tmp / "p.toml"
        path.write_text("""
[engagement]
id = "X"
start = 2026-01-01T00:00:00Z
end = 2099-01-01T00:00:00-08:00
[scope]
include = ["10.0.0.0/8"]
[[action]]
name = "recon"
match = ["NMAP"]
[[stop.health_check]]
url = "https://app.staging.example.com/health"
max_latency_ms = 500
[hooks]
on_stop = [["echo", "restore"]]
""")
        p = load_policy(path)
        self.assertEqual(p.engagement.end.utcoffset().total_seconds(), -8 * 3600)
        self.assertEqual(p.actions[0].match, ("nmap",))
        self.assertEqual(p.stop.health_checks[0].max_latency_ms, 500.0)
        self.assertEqual(p.hooks.on_stop, (("echo", "restore"),))
        self.assertEqual(len(p.sha256), 64)


if __name__ == "__main__":
    unittest.main()
