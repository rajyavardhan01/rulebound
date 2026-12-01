from __future__ import annotations

import json
import os
import threading
import unittest

from rulebound.audit import GENESIS, AuditLog, redact, redact_argv, verify_log
from rulebound.engine import ConfigurationError, Guard
from support import TempDirTest


class ChainTests(TempDirTest):
    def build(self, n: int = 5, key: bytes | None = None) -> AuditLog:
        log = AuditLog(self.tmp / "audit.jsonl", engagement_id="E-1", hmac_key=key)
        for i in range(n):
            log.append("decision", tool=f"t{i}", verdict="allow")
        return log

    def lines(self) -> list[str]:
        return (self.tmp / "audit.jsonl").read_text().splitlines()

    def write(self, lines: list[str]) -> None:
        (self.tmp / "audit.jsonl").write_text("\n".join(lines) + "\n")

    def test_chain_is_intact(self) -> None:
        self.build()
        entries = [json.loads(x) for x in self.lines()]
        self.assertEqual([e["seq"] for e in entries], [1, 2, 3, 4, 5])
        self.assertEqual(entries[0]["prev_hash"], GENESIS)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])
        r = verify_log(self.tmp / "audit.jsonl")
        self.assertTrue(r.ok, r.summary())
        self.assertEqual((r.entries, r.head_seq, r.head_hash), (5, 5, entries[-1]["hash"]))

    def test_modified_entry(self) -> None:
        self.build()
        lines = self.lines()
        entry = json.loads(lines[2])
        entry["verdict"] = "deny"
        lines[2] = json.dumps(entry)
        self.write(lines)
        r = verify_log(self.tmp / "audit.jsonl")
        self.assertFalse(r.ok)
        self.assertEqual((r.broken_seq, r.line), (3, 3))
        self.assertIn("modified", r.error)

    def test_deleted_entry(self) -> None:
        self.build()
        lines = self.lines()
        del lines[2]
        self.write(lines)
        r = verify_log(self.tmp / "audit.jsonl")
        self.assertFalse(r.ok)
        self.assertEqual(r.broken_seq, 3)
        self.assertIn("expected seq 3", r.error)

    def test_reordered_entries(self) -> None:
        self.build()
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.write(lines)
        r = verify_log(self.tmp / "audit.jsonl")
        self.assertFalse(r.ok)
        self.assertEqual(r.broken_seq, 2)

    def test_garbage_line(self) -> None:
        self.build(2)
        self.write([*self.lines(), "{not json"])
        self.assertIn("not valid JSON", verify_log(self.tmp / "audit.jsonl").error)

    def test_missing_and_empty(self) -> None:
        self.assertFalse(verify_log(self.tmp / "nope.jsonl").ok)
        (self.tmp / "empty.jsonl").write_text("")
        self.assertIn("empty", verify_log(self.tmp / "empty.jsonl").error)

    def test_hmac_mode(self) -> None:
        self.build(3, key=b"s3cret")
        self.assertEqual(json.loads(self.lines()[0])["alg"], "hmac-sha256")
        self.assertTrue(verify_log(self.tmp / "audit.jsonl", b"s3cret").ok)
        self.assertIn("provide the key", verify_log(self.tmp / "audit.jsonl").error)
        self.assertIn("modified", verify_log(self.tmp / "audit.jsonl", b"wrong").error)

    def test_concurrent_appends(self) -> None:
        log = AuditLog(self.tmp / "audit.jsonl", engagement_id="E-1")

        def worker(n: int) -> None:
            for i in range(25):
                log.append("decision", tool=f"w{n}-{i}")

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        r = verify_log(self.tmp / "audit.jsonl")
        self.assertTrue(r.ok, r.summary())
        self.assertEqual(r.entries, 100)


class RedactionTests(TempDirTest):
    KEYS = ("password", "token", "secret", "api_key", "authorization", "cookie")

    def test_nested_keys(self) -> None:
        value = {"user": "bob", "Password": "x", "headers": {"Authorization": "Bearer t",
                                                             "X-API-Key": "k"},
                 "items": [{"access_token": "a", "max_tokens": 10}], "client_secret": "s"}
        self.assertEqual(redact(value, self.KEYS), {
            "user": "bob", "Password": "[REDACTED]",
            "headers": {"Authorization": "[REDACTED]", "X-API-Key": "[REDACTED]"},
            "items": [{"access_token": "[REDACTED]", "max_tokens": 10}],
            "client_secret": "[REDACTED]"})

    def test_inline_credentials(self) -> None:
        self.assertEqual(redact("Authorization: Bearer abc.def", self.KEYS),
                         "Authorization: [REDACTED]")
        self.assertEqual(redact("token is Bearer eyJ0eXAi", self.KEYS),
                         "token is Bearer [REDACTED]")

    def test_argv(self) -> None:
        argv = ["-u", "admin", "--password", "hunter2", "--api-key=abc", "--rate", "5",
                "-H", "Cookie: sid=1"]
        self.assertEqual(redact_argv(argv, self.KEYS),
                         ["-u", "admin", "--password", "[REDACTED]", "--api-key=[REDACTED]",
                          "--rate", "5", "-H", "Cookie: [REDACTED]"])

    def test_guard_redacts_but_hashes_original(self) -> None:
        g = Guard(self.policy())
        g.check("http_get", {"url": "https://app.staging.example.com/", "token": "t0p"})
        entry = self.audit_entries(g.policy)[0]
        self.assertEqual(entry["args"]["token"], "[REDACTED]")
        self.assertEqual(len(entry["args_sha256"]), 64)
        self.assertNotIn("t0p", (self.tmp / ".rulebound" / "audit.jsonl").read_text())

    def test_hmac_env_required_when_configured(self) -> None:
        os.environ.pop("RB_TEST_KEY", None)
        p = self.policy(audit={"hmac_key_env": "RB_TEST_KEY"})
        with self.assertRaises(ConfigurationError):
            Guard(p)
        os.environ["RB_TEST_KEY"] = "k"
        g = Guard(p)
        g.check("http_get", {"url": "https://app.staging.example.com/"})
        self.assertTrue(verify_log(p.audit_path, b"k").ok)


if __name__ == "__main__":
    unittest.main()
