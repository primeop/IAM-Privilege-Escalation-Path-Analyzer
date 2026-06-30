"""Privilege-escalation technique detection on identity policies.

Matches a principal's *effective* granted actions against the technique catalog. A
technique fires when every AND-group is satisfied by at least one granted action. The
resulting finding documents the action combination and its remediation so the issue
can be fixed.
"""

from __future__ import annotations

from typing import List, Optional

from ..findings import Finding, Severity
from ..matching import any_action_matches, resource_is_wildcard
from ..models import Principal, Statement
from ..techniques import TECHNIQUES, Technique


def _effective_allow_actions(principal: Principal) -> List[str]:
    """Granted action patterns across all Allow statements, deduplicated."""
    if principal.policy is None:
        return []
    seen: List[str] = []
    for action in principal.policy.allowed_actions():
        if action not in seen:
            seen.append(action)
    return seen


def _statement_blocks_with_condition(principal: Principal, action: str) -> bool:
    """True if every Allow statement granting ``action`` carries a Condition.

    Used only to annotate findings: a conditioned grant is lower-confidence because the
    condition may already restrict abuse. We do not suppress the finding (the condition
    could be ineffective), but we record it in metadata.
    """
    if principal.policy is None:
        return False
    granting: List[Statement] = []
    for stmt in principal.policy.allow_statements():
        if any_action_matches(stmt.actions, action):
            granting.append(stmt)
    if not granting:
        return False
    return all(s.has_condition for s in granting)


def _action_granted_on_wildcard_resource(principal: Principal, action: str) -> bool:
    """True if any Allow statement granting ``action`` also uses ``Resource: "*"``.

    Most escalation techniques only work when the dangerous action can target arbitrary
    (or privileged) resources. A grant scoped to specific resource ARNs is materially
    lower risk, so we use this to decide whether to downgrade severity.
    """
    if principal.policy is None:
        return False
    for stmt in principal.policy.allow_statements():
        if any_action_matches(stmt.actions, action):
            resources = stmt.resources or ["*"]
            if any(resource_is_wildcard(r) for r in resources):
                return True
    return False


def _satisfies(technique: Technique, granted: List[str]) -> Optional[List[str]]:
    """Return the concrete actions satisfying the technique, or None if unmet."""
    matched: List[str] = []
    for group in technique.requires:
        # Find any one action in this OR-group that is granted.
        group_hit = None
        for needed in group:
            if any_action_matches(granted, needed):
                group_hit = needed
                break
        if group_hit is None:
            return None
        matched.append(group_hit)
    return matched


def check_privesc(principal: Principal) -> List[Finding]:
    findings: List[Finding] = []
    granted = _effective_allow_actions(principal)
    if not granted:
        return findings

    for technique in TECHNIQUES:
        matched = _satisfies(technique, granted)
        if matched is None:
            continue

        conditioned = all(
            _statement_blocks_with_condition(principal, a) for a in matched
        )
        # Risk amplifier: the technique is most dangerous when its actions can target
        # arbitrary resources. If every matched action is scoped to specific ARNs,
        # downgrade severity one level (still reported for review).
        on_wildcard = any(
            _action_granted_on_wildcard_resource(principal, a) for a in matched
        )
        severity = technique.severity if on_wildcard else technique.severity.downgraded(1)

        description = technique.description
        if not on_wildcard:
            description += (
                " (Note: granted on specific resource ARNs rather than '*', which "
                "limits the blast radius — severity downgraded accordingly.)"
            )

        findings.append(
            Finding(
                rule_id=technique.rule_id,
                title=f"Privilege-escalation path: {technique.name}",
                severity=severity,
                principal=principal.name,
                description=description,
                remediation=technique.remediation,
                actions=matched,
                path=[f"{principal.name} has {a}" for a in matched]
                + [f"=> escalate via {technique.name}"],
                references=technique.references,
                source=principal.source,
                metadata={
                    "technique": technique.name,
                    "all_grants_conditioned": conditioned,
                },
            )
        )

    return findings
