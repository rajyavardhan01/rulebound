"""Guarding an agent's tools in-process with the rulebound Python API.

Run from the repository root (no network access is performed - the tools are stubs):

    PYTHONPATH=src python3 examples/python_agent.py
"""

from __future__ import annotations

from pathlib import Path

from rulebound import ActionBlocked, Guard

guard = Guard.from_file(Path(__file__).with_name("policy.toml"))


@guard.wrap("http_get")
def http_get(url: str) -> str:
    """A tool the agent may call. Replace the stub with a real HTTP client."""
    return f"<html>stub response for {url}</html>"


@guard.wrap("port_scan")
def port_scan(host: str, ports: str = "1-1024") -> str:
    return f"stub scan of {host}:{ports}"


def agent_step(tool, **kwargs) -> None:
    try:
        print("OK     ", tool(**kwargs))
    except ActionBlocked as exc:
        print("BLOCKED", "; ".join(exc.decision.reasons))


if __name__ == "__main__":
    agent_step(http_get, url="https://app.staging.example.com/login")  # recon, pre-approved
    agent_step(port_scan, host="web.staging.example.com")              # scan, pre-approved
    agent_step(http_get, url="https://payments.staging.example.com/")  # excluded host
    agent_step(http_get, url="https://unrelated.example.net/")         # not in scope
    print("audit log:", guard.policy.audit_path)
