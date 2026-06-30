"""Finding model and severity definitions shared across all checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]

    def downgraded(self, steps: int = 1) -> "Severity":
        """Return a severity ``steps`` levels lower (clamped at INFO)."""
        order = [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]
        idx = max(0, order.index(self) - steps)
        return order[idx]

    @property
    def sarif_level(self) -> str:
        # SARIF only defines error/warning/note/none.
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        if self is Severity.LOW:
            return "note"
        return "none"


@dataclass
class Finding:
    """A single reported issue.

    ``rule_id`` is stable and machine-friendly (e.g. ``PRIVESC_CREATE_POLICY_VERSION``).
    ``path`` is the escalation chain when relevant (ordered actions/steps).
    """

    rule_id: str
    title: str
    severity: Severity
    principal: str
    description: str
    remediation: str = ""
    actions: List[str] = field(default_factory=list)
    path: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    source: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "principal": self.principal,
            "description": self.description,
            "remediation": self.remediation,
            "actions": self.actions,
            "path": self.path,
            "references": self.references,
            "source": self.source,
            "metadata": self.metadata,
        }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Sort by severity (desc) then principal then rule_id for stable output."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.principal, f.rule_id),
    )
