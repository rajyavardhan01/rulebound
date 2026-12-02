"""rulebound — rules of engagement for AI security agents.

Scope, graduated autonomy, human approvals, a kill switch and a tamper-evident
audit trail, enforced at the tool-call boundary (MCP proxy, CLI wrapper or
Python API). Standard library only.
"""

from __future__ import annotations

__version__ = "0.1.4"

from .engine import ALLOW, DENY, ESCALATE, ActionBlocked, Decision, Guard  # noqa: E402
from .policy import Policy, PolicyError, load_policy  # noqa: E402

__all__ = [
    "ALLOW",
    "DENY",
    "ESCALATE",
    "ActionBlocked",
    "Decision",
    "Guard",
    "Policy",
    "PolicyError",
    "__version__",
    "load_policy",
]
