"""Top-level orchestration: run all checks over a set of principals."""

from __future__ import annotations

from typing import List

from .checks import check_privesc, check_trust, check_wildcards
from .findings import Finding, Severity
from .graph import analyze_paths
from .models import Principal


def analyze(principals: List[Principal], include_paths: bool = True) -> List[Finding]:
    """Run every detection check and return the combined findings."""
    findings: List[Finding] = []
    for p in principals:
        findings.extend(check_wildcards(p))
        findings.extend(check_trust(p))
        findings.extend(check_privesc(p))
    if include_paths:
        findings.extend(analyze_paths(principals))
    return findings


def highest_severity(findings: List[Finding]) -> Severity:
    if not findings:
        return Severity.INFO
    return max((f.severity for f in findings), key=lambda s: s.rank)
