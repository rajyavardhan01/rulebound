from __future__ import annotations

import json
import queue
import signal
import subprocess
import sys
import threading
import time
import unittest

from support import FIXTURES, ROOT, TempDirTest, subprocess_env


class MCPProxyEndToEndTests(TempDirTest):
    def setUp(self) -> None:
        super().setUp()
        self.server_log = self.tmp / "server.log"
        self.policy_path = self.policy_file(
            action=[{"name": "recon", "match": ["http_get"], "risk": "low"},
                    {"name": "scan", "match": ["port_scan"], "risk": "medium"}],
            approval={"mode": "deny", "pre_approved": ["recon"]})
        env = subprocess_env()
        env["FAKE_MCP_LOG"] = str(self.server_log)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "rulebound", "mcp-proxy", "--policy", str(self.policy_path),
             "--", sys.executable, str(FIXTURES / "fake_mcp_server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            cwd=ROOT)
        self.out: queue.Queue[dict] = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()

    def tearDown(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()
        super().tearDown()

    def _reader(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            if line.strip():
                self.out.put(json.loads(line))

    def send(self, msg: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def recv(self) -> dict:
        return self.out.get(timeout=20)

    def call(self, msg_id: int, name: str, arguments: dict) -> dict:
        self.send({"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}})
        resp = self.recv()
        self.assertEqual(resp["id"], msg_id)
        return resp

    def test_session(self) -> None:
        self.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "test-client", "version": "1"}}})
        self.assertEqual(self.recv()["result"]["serverInfo"]["name"], "fake")
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = [t["name"] for t in self.recv()["result"]["tools"]]
        self.assertEqual(tools, ["http_get", "port_scan", "mystery_tool"])

        allowed = self.call(3, "http_get", {"url": "https://app.staging.example.com/health"})
        self.assertFalse(allowed["result"]["isError"])
        self.assertEqual(allowed["result"]["content"][0]["text"], "called http_get")

        out_of_scope = self.call(4, "http_get", {"url": "https://evil.example.org/"})
        self.assertTrue(out_of_scope["result"]["isError"])
        self.assertIn("not in scope", out_of_scope["result"]["content"][0]["text"])

        escalated = self.call(5, "port_scan", {"host": "web.staging.example.com"})
        self.assertTrue(escalated["result"]["isError"])
        self.assertIn("escalation rejected", escalated["result"]["content"][0]["text"])

        unknown = self.call(6, "mystery_tool", {"x": 1})
        self.assertTrue(unknown["result"]["isError"])

        assert self.proc.stdin is not None
        self.proc.stdin.close()
        self.assertEqual(self.proc.wait(timeout=20), 0)

        received = self.server_log.read_text().splitlines()
        self.assertEqual(received[0], "initialize")
        self.assertIn("notification:notifications/initialized", received)
        calls = [r for r in received if r.startswith("tools/call:")]
        self.assertEqual(len(calls), 1, received)  # blocked calls never reached the server
        self.assertTrue(calls[0].startswith("tools/call:http_get:"))

        entries = [json.loads(x) for x in
                   (self.tmp / ".rulebound" / "audit.jsonl").read_text().splitlines()]
        events = [e["event"] for e in entries]
        for expected in ("mcp_proxy_start", "mcp_initialize", "mcp_tools_list", "decision",
                         "approval", "mcp_proxy_stop"):
            self.assertIn(expected, events)
        tools_list = next(e for e in entries if e["event"] == "mcp_tools_list")
        self.assertEqual(tools_list["unclassified"], ["mystery_tool"])

    def test_unparseable_lines_are_forwarded(self) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(b"this is not json\n")
        self.proc.stdin.flush()
        self.send({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        self.assertEqual(self.recv()["id"], 9)
        self.proc.stdin.close()
        self.proc.wait(timeout=20)


if __name__ == "__main__":
    unittest.main()


class MCPProxyShutdownTests(TempDirTest):
    """The proxy must exit promptly even when the server (and its children) will not."""

    def _start(self) -> subprocess.Popen:
        self.policy_path = self.policy_file(
            action=[{"name": "recon", "match": ["http_get"], "risk": "low"}],
            approval={"mode": "deny", "pre_approved": ["recon"]})
        env = subprocess_env()
        env["RULEBOUND_MCP_SHUTDOWN_GRACE"] = "0.5"
        return subprocess.Popen(
            [sys.executable, "-m", "rulebound", "mcp-proxy", "--policy", str(self.policy_path),
             "--", sys.executable, str(FIXTURES / "stubborn_mcp_server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            cwd=ROOT,
        )

    def _handshake(self, proc: subprocess.Popen) -> None:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                     "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                "clientInfo": {"name": "t", "version": "0"}}}).encode() + b"\n")
        proc.stdin.flush()
        self.assertIn(b"stubborn", proc.stdout.readline())

    def test_client_eof_stops_stubborn_server_group(self) -> None:
        proc = self._start()
        try:
            self._handshake(proc)
            start = time.monotonic()
            proc.stdin.close()
            proc.wait(timeout=15)
            self.assertLess(time.monotonic() - start, 10)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdout.close()
            proc.stderr.close()

    def test_sigterm_stops_proxy_promptly(self) -> None:
        proc = self._start()
        try:
            self._handshake(proc)
            start = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=15)
            self.assertLess(time.monotonic() - start, 10)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
