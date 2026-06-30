"""Machine-readable JSON report."""

from __future__ import annotations

import json
from typing import Dict, List

from .. import __version__
from ..findings import Finding, Severity, sort_findings


def build_json(findings: List[Finding]) -> Dict:
    findings = sort_findings(findings)
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    return {
        "tool": "iam-pathfinder",
        "version": __version__,
        "summary": {
            "total": len(findings),
            "by_severity": {sev.value: counts.get(sev.value, 0) for sev in Severity},
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_json(findings: List[Finding], indent: int = 2) -> str:
    return json.dumps(build_json(findings), indent=indent, sort_keys=False)
