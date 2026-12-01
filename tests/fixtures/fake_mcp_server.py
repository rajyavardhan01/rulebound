"""A minimal MCP stdio server used by the proxy tests.

It records every message it receives in the file named by $FAKE_MCP_LOG so the
tests can prove that blocked tool calls never reached the server.
"""

import json
import os
import sys

LOG = os.environ.get("FAKE_MCP_LOG")


def record(kind: str) -> None:
    if LOG:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(kind + "\n")


def reply(msg_id, result) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        record("garbage")
        continue
    method = msg.get("method")
    if "id" not in msg:
        record(f"notification:{method}")
        continue
    if method == "initialize":
        record("initialize")
        reply(msg["id"], {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                          "serverInfo": {"name": "fake", "version": "0"}})
    elif method == "tools/list":
        record("tools/list")
        reply(msg["id"], {"tools": [{"name": "http_get", "inputSchema": {"type": "object"}},
                                    {"name": "port_scan", "inputSchema": {"type": "object"}},
                                    {"name": "mystery_tool", "inputSchema": {"type": "object"}}]})
    elif method == "tools/call":
        params = msg.get("params") or {}
        record(f"tools/call:{params.get('name')}:{json.dumps(params.get('arguments'))}")
        reply(msg["id"], {"content": [{"type": "text", "text": f"called {params.get('name')}"}],
                          "isError": False})
    else:
        record(f"request:{method}")
        reply(msg["id"], {})
