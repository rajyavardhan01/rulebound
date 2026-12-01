"""An MCP 'server' that ignores stdin EOF and leaves a grandchild holding stdout open.

Reproduces wrappers such as `npx <server>` whose real server outlives the wrapper.
"""
import json
import subprocess
import sys
import time

# The grandchild inherits our stdout, so the proxy only sees EOF once it is killed too.
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        reply = {"jsonrpc": "2.0", "id": msg["id"], "result": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {"name": "stubborn", "version": "0"}}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
time.sleep(120)  # ignore EOF
