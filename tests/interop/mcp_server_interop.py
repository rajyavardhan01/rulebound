"""End-to-end interop check: rulebound mcp-proxy in front of a real MCP server.

Usage:
    python tests/interop/mcp_server_interop.py -- <server command ...>

The default scenario targets a browser-automation MCP server whose tools take URLs
(for example ``npx -y chrome-devtools-mcp@0.20.2 --headless --isolated``). It checks that:

* the MCP handshake and ``tools/list`` pass through unchanged,
* an in-scope ``new_page`` call reaches the server and succeeds,
* an out-of-scope ``new_page`` call is blocked and never reaches the server,
* a tool in a non-pre-approved class is escalated and rejected,
* the audit chain verifies afterwards.

Exit code 0 on success, 1 on any failed expectation. Not part of the unit test suite
because it needs Node.js and a browser.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

SRC = Path(__file__).resolve().parents[2] / "src"

POLICY = """
[engagement]
id = "MCP-INTEROP"
name = "Interop test with a real MCP server"
owner = "ci"
authorized_by = "ci"
authorization_ref = "interop"
start = {start}
end = {end}
environment = "isolated"

[scope]
include = ["https://example.com/"]
require_target = false

[autonomy]
level = "semi"

[[action]]
name = "browse"
match = ["new_page", "navigate_page", "list_pages", "take_snapshot", "select_page", "close_page", "wait_for"]
risk = "low"

[[action]]
name = "script"
match = ["evaluate_script"]
risk = "high"

[approval]
mode = "deny"
pre_approved = ["browse"]

[audit]
path = "audit.jsonl"
"""


def main(argv: list[str]) -> int:
    if "--" not in argv:
        print(__doc__)
        return 2
    server_cmd = argv[argv.index("--") + 1 :]
    work = Path(tempfile.mkdtemp(prefix="rulebound-interop-"))
    now = datetime.now(UTC)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    (work / "policy.toml").write_text(
        POLICY.format(start=(now - timedelta(hours=1)).strftime(fmt),
                      end=(now + timedelta(hours=2)).strftime(fmt)),
        encoding="utf-8",
    )
    env = dict(os.environ, PYTHONPATH=str(SRC))
    proc = subprocess.Popen(
        [sys.executable, "-m", "rulebound", "mcp-proxy", "--policy", "policy.toml", "--", *server_cmd],
        cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1,
    )
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(target=lambda: [lines.put(x) for x in proc.stdout], daemon=True).start()
    stderr: list[str] = []
    threading.Thread(target=lambda: [stderr.append(x) for x in proc.stderr], daemon=True).start()

    def send(msg: dict) -> None:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def wait(msg_id: int, timeout: float = 120) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = json.loads(lines.get(timeout=1))
            except (queue.Empty, json.JSONDecodeError):
                continue
            if msg.get("id") == msg_id:
                return msg
        raise TimeoutError(f"no response to request {msg_id}")

    failures: list[str] = []

    def expect(cond: bool, label: str) -> None:
        print(("PASS " if cond else "FAIL ") + label)
        if not cond:
            failures.append(label)

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "rulebound-interop", "version": "0"}}})
        init = wait(1)
        expect("serverInfo" in init.get("result", {}), f"initialize -> {init.get('result', {}).get('serverInfo')}")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = [t["name"] for t in wait(2).get("result", {}).get("tools", [])]
        expect(bool(tools), f"tools/list -> {len(tools)} tools")

        def call(msg_id: int, name: str, args: dict) -> tuple[bool, str]:
            send({"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
                  "params": {"name": name, "arguments": args}})
            res = wait(msg_id).get("result", {})
            text = " ".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
            return bool(res.get("isError")), text

        err, text = call(10, "new_page", {"url": "https://example.com/"})
        hosts = {urlparse(tok).hostname for tok in text.split() if tok.startswith("http")}
        reached = any(host == "example.com" for host in hosts)
        expect(not err and reached, "in-scope new_page reaches the server")
        err, text = call(11, "new_page", {"url": "https://example.org/"})
        expect(err and text.startswith("Blocked by rulebound"), "out-of-scope new_page is blocked")
        err, text = call(12, "evaluate_script", {"function": "() => document.title"})
        expect(err and "escalation rejected" in text, "non-pre-approved tool is escalated and rejected")
        err, text = call(13, "list_pages", {})
        expect(not err and "example.org" not in text, "blocked page never opened on the server")
    except TimeoutError as exc:
        failures.append(str(exc))
        print("FAIL", exc)
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=10)

    verify = subprocess.run([sys.executable, "-m", "rulebound", "audit", "verify", "audit.jsonl"],
                            cwd=work, env=env, capture_output=True, text=True)
    expect(verify.returncode == 0, f"audit verify -> {verify.stdout.strip()}")
    if failures:
        print("".join(stderr)[-2000:], file=sys.stderr)
        return 1
    print(f"all checks passed (work dir: {work})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
