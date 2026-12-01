"""``rulebound mcp-proxy``: a policy-enforcing proxy for MCP servers over stdio.

The proxy sits between an MCP client (the agent host) and a real MCP server:

    client <-- stdio --> rulebound mcp-proxy <-- stdio --> server

Messages are newline-delimited JSON-RPC 2.0 (the MCP stdio transport). Every
client request with method ``tools/call`` is authorized against the policy;
blocked calls are answered by the proxy with an ``isError`` tool result and are
never forwarded. Everything else is relayed unchanged.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import signal
import sys
from typing import Any

from .audit import sha256_hex
from .engine import Guard
from .health import HealthMonitor

STREAM_LIMIT = 64 * 1024 * 1024  # MCP messages (e.g. base64 content) can be large


def blocked_response(msg_id: Any, reasons: list[str]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {
            "content": [{"type": "text", "text": "Blocked by rulebound: " + "; ".join(reasons)}],
            "isError": True,
        },
    }


class MCPProxy:
    def __init__(self, guard: Guard, server_argv: list[str]) -> None:
        self.guard = guard
        self.server_argv = server_argv
        self._out_lock = asyncio.Lock()
        self._child_lock = asyncio.Lock()
        self._list_ids: set[Any] = set()
        self._tasks: set[asyncio.Task[None]] = set()
        self.child: asyncio.subprocess.Process | None = None

    # ------------------------------------------------------------------ I/O helpers

    async def _to_client(self, data: bytes) -> None:
        async with self._out_lock:
            sys.stdout.buffer.write(data if data.endswith(b"\n") else data + b"\n")
            sys.stdout.buffer.flush()

    async def _to_server(self, data: bytes) -> None:
        assert self.child is not None and self.child.stdin is not None
        async with self._child_lock:
            self.child.stdin.write(data if data.endswith(b"\n") else data + b"\n")
            with contextlib.suppress(ConnectionResetError, BrokenPipeError):
                await self.child.stdin.drain()

    # ------------------------------------------------------------------ message handling

    async def _handle_client_message(self, msg: Any, raw: bytes) -> None:
        if isinstance(msg, list):  # legacy JSON-RPC batch: handle element by element
            for item in msg:
                await self._handle_client_message(item, json.dumps(item).encode("utf-8"))
            return
        if not isinstance(msg, dict):
            await self._to_server(raw)
            return
        method = msg.get("method")
        if method == "tools/call" and "id" in msg:
            task = asyncio.create_task(self._handle_tool_call(msg, raw))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            return
        if method == "initialize":
            params = msg.get("params") or {}
            self.guard.audit("mcp_initialize", client=params.get("clientInfo"),
                             protocol_version=params.get("protocolVersion"),
                             server_command=self.server_argv)
        elif method == "tools/list" and "id" in msg:
            self._list_ids.add(msg["id"])
        await self._to_server(raw)

    async def _handle_tool_call(self, msg: dict[str, Any], raw: bytes) -> None:
        params = msg.get("params") or {}
        name = str(params.get("name", ""))
        arguments = params.get("arguments")
        decision = await asyncio.to_thread(self.guard.authorize, name, arguments)
        if decision.allowed:
            await self._to_server(raw)
        else:
            resp = blocked_response(msg.get("id"), decision.reasons)
            await self._to_client(json.dumps(resp).encode("utf-8"))

    def _observe_server_message(self, msg: Any) -> None:
        if isinstance(msg, dict) and "id" in msg and msg.get("id") in self._list_ids:
            self._list_ids.discard(msg.get("id"))
            tools = ((msg.get("result") or {}).get("tools")) or []
            names = [t.get("name") for t in tools if isinstance(t, dict)]
            self.guard.audit("mcp_tools_list", tools=names,
                             unclassified=[n for n in names if n and self.guard.classify(n) is None])

    # ------------------------------------------------------------------ pumps

    async def _client_pump(self, reader: asyncio.StreamReader) -> None:
        while True:
            line = await reader.readline()
            if not line:
                break
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self.guard.audit("mcp_unparseable", direction="client_to_server",
                                 length=len(line), sha256=sha256_hex(line))
                await self._to_server(line)
                continue
            await self._handle_client_message(msg, line)
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
        if self.child is not None and self.child.stdin is not None:
            with contextlib.suppress(Exception):
                self.child.stdin.close()

    async def _server_pump(self) -> None:
        assert self.child is not None and self.child.stdout is not None
        while True:
            line = await self.child.stdout.readline()
            if not line:
                break
            try:
                self._observe_server_message(json.loads(line))
            except ValueError:
                pass
            await self._to_client(line)

    async def run(self) -> int:
        self.child = await asyncio.create_subprocess_exec(
            *self.server_argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=None, limit=STREAM_LIMIT)
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=STREAM_LIMIT)
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)

        def _terminate() -> None:
            if self.child and self.child.returncode is None:
                self.child.terminate()

        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.add_signal_handler(sig, _terminate)

        monitor = None
        if self.guard.policy.stop.health_checks:
            monitor = HealthMonitor(
                self.guard.policy.stop.health_checks,
                lambda reason: self.guard.trip(reason, source="health-monitor")).start()
        self.guard.audit("mcp_proxy_start", server_command=self.server_argv)
        client_task = asyncio.create_task(self._client_pump(reader))
        server_task = asyncio.create_task(self._server_pump())
        try:
            done, _ = await asyncio.wait({client_task, server_task},
                                         return_when=asyncio.FIRST_COMPLETED)
            if client_task in done and server_task not in done:
                # Client hung up: we closed the server's stdin; give it a moment to exit.
                try:
                    await asyncio.wait_for(asyncio.shield(server_task), timeout=5)
                except TimeoutError:
                    _terminate()
                    await server_task
        finally:
            client_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await client_task
            if monitor is not None:
                monitor.stop()
        try:
            code = await asyncio.wait_for(self.child.wait(), timeout=5)
        except TimeoutError:
            self.child.kill()
            code = await self.child.wait()
        self.guard.audit("mcp_proxy_stop", exit_code=code)
        return code


def run_mcp_proxy(guard: Guard, server_argv: list[str]) -> int:
    if not server_argv:
        print("rulebound: mcp-proxy needs the MCP server command after --", file=sys.stderr)
        return 2
    try:
        return asyncio.run(MCPProxy(guard, server_argv).run())
    except FileNotFoundError:
        print(f"rulebound: MCP server command not found: {server_argv[0]}", file=sys.stderr)
        return 127
