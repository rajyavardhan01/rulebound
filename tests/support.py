"""Shared helpers for the rulebound test suite."""

from __future__ import annotations

import copy
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from rulebound.policy import Policy, parse_policy

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

BASE: dict[str, Any] = {
    "engagement": {
        "id": "T-001",
        "name": "unit test engagement",
        "owner": "tests",
        "authorized_by": "test owner",
        "authorization_ref": "TEST-1",
        "start": "2026-01-01T00:00:00+00:00",
        "end": "2099-01-01T00:00:00+00:00",
        "environment": "staging",
    },
    "scope": {
        "include": ["10.20.0.0/16", "*.staging.example.com", "https://app.example.com/api/",
                    "2001:db8::/48", "lab.example.org:8443"],
        "exclude": ["10.20.5.10", "payments.staging.example.com", "10.20.9.0/24"],
    },
    "autonomy": {"level": "semi"},
    "action": [
        {"name": "recon", "match": ["nmap", "http_get", "curl", "python*"], "risk": "low"},
        {"name": "scan", "match": ["port_scan", "nuclei"], "risk": "medium"},
        {"name": "exploit", "match": ["sqlmap", "exploit_*"], "risk": "high"},
        {"name": "breakglass", "match": ["breakglass"], "risk": "critical"},
        {"name": "destructive", "match": ["drop_*", "rm"], "risk": "critical", "deny": True},
    ],
    "approval": {"mode": "deny", "pre_approved": ["recon", "breakglass"], "timeout_seconds": 5},
    "limits": {"max_actions_per_minute": 1000, "max_consecutive_denials": 1000},
    "audit": {"path": ".rulebound/audit.jsonl"},
}


def merged(**sections: Any) -> dict[str, Any]:
    """BASE with per-section overrides; a value of None removes the section."""
    data = copy.deepcopy(BASE)
    for key, value in sections.items():
        if value is None:
            data.pop(key, None)
        elif isinstance(value, dict) and isinstance(data.get(key), dict):
            data[key] = {**data[key], **value}
        else:
            data[key] = value
    return data


class TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="rulebound-test-"))
        self._old_env = dict(os.environ)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._old_env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def policy(self, **sections: Any) -> Policy:
        return parse_policy(merged(**sections), base_dir=self.tmp)

    def policy_file(self, name: str = "policy.json", **sections: Any) -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(merged(**sections), indent=2), encoding="utf-8")
        return path

    def audit_entries(self, policy: Policy) -> list[dict[str, Any]]:
        path = policy.audit_path
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env
