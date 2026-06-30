"""Normalized data models for IAM policy documents.

AWS policy JSON is permissive about shapes: ``Action`` may be a string or a list,
``Statement`` may be a dict or a list, ``Principal`` may be ``"*"``, a string, or a
mapping of principal types to one-or-many ARNs. These models normalize all of that
into predictable Python structures so the detection engine can stay simple.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _as_list(value: Any) -> List[Any]:
    """Coerce a scalar-or-list field into a list (None -> [])."""
    if value is None:
        return []
    if isinstance(value, list):
        return list(value)
    return [value]


@dataclass
class Statement:
    """A single normalized IAM statement."""

    effect: str = "Allow"
    actions: List[str] = field(default_factory=list)
    not_actions: List[str] = field(default_factory=list)
    resources: List[str] = field(default_factory=list)
    not_resources: List[str] = field(default_factory=list)
    principals: Dict[str, List[str]] = field(default_factory=dict)
    not_principals: Dict[str, List[str]] = field(default_factory=dict)
    condition: Dict[str, Any] = field(default_factory=dict)
    sid: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_allow(self) -> bool:
        return self.effect.lower() == "allow"

    @property
    def has_condition(self) -> bool:
        return bool(self.condition)

    @staticmethod
    def _normalize_principal(value: Any) -> Dict[str, List[str]]:
        if value is None:
            return {}
        # "Principal": "*"
        if isinstance(value, str):
            return {"AWS": [value]} if value == "*" else {"AWS": [value]}
        # "Principal": {"AWS": "...", "Service": [...]}
        out: Dict[str, List[str]] = {}
        if isinstance(value, dict):
            for ptype, pval in value.items():
                out[ptype] = _as_list(pval)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Statement":
        return cls(
            effect=data.get("Effect", "Allow"),
            actions=[a for a in _as_list(data.get("Action"))],
            not_actions=[a for a in _as_list(data.get("NotAction"))],
            resources=[r for r in _as_list(data.get("Resource"))],
            not_resources=[r for r in _as_list(data.get("NotResource"))],
            principals=cls._normalize_principal(data.get("Principal")),
            not_principals=cls._normalize_principal(data.get("NotPrincipal")),
            condition=data.get("Condition", {}) or {},
            sid=data.get("Sid"),
            raw=data,
        )


@dataclass
class PolicyDocument:
    """A normalized policy document (identity policy or trust/resource policy)."""

    version: str = "2012-10-17"
    statements: List[Statement] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PolicyDocument":
        stmts = _as_list(data.get("Statement"))
        return cls(
            version=data.get("Version", "2012-10-17"),
            statements=[Statement.from_dict(s) for s in stmts],
            raw=data,
        )

    def allow_statements(self) -> List[Statement]:
        return [s for s in self.statements if s.is_allow]

    def allowed_actions(self) -> List[str]:
        """All actions granted across Allow statements (excludes NotAction logic)."""
        actions: List[str] = []
        for s in self.allow_statements():
            actions.extend(s.actions)
        return actions


@dataclass
class Principal:
    """An IAM principal under analysis (a role, user, or group).

    ``name`` is a human label, ``kind`` is one of role/user/group, ``policy`` is the
    combined identity policy, and ``trust`` is the assume-role trust policy (roles only).
    """

    name: str
    kind: str = "role"
    policy: Optional[PolicyDocument] = None
    trust: Optional[PolicyDocument] = None
    source: Optional[str] = None  # originating file path, for reporting
