"""SARIF 2.1.0 report for CI / code-scanning dashboards (e.g. GitHub Advanced Security)."""

from __future__ import annotations

import json
from typing import Dict, List

from .. import __version__
from ..findings import Finding, sort_findings

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _rules(findings: List[Finding]) -> List[Dict]:
    seen: Dict[str, Dict] = {}
    for f in findings:
        if f.rule_id in seen:
            continue
        seen[f.rule_id] = {
            "id": f.rule_id,
            "name": f.rule_id.title().replace("_", ""),
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.description},
            "helpUri": f.references[0] if f.references else "https://github.com/kamalesh/iam-pathfinder",
            "help": {"text": f.remediation or "See description."},
            "defaultConfiguration": {"level": f.severity.sarif_level},
            "properties": {"security-severity": _security_severity(f)},
        }
    return list(seen.values())


def _security_severity(f: Finding) -> str:
    # GitHub uses a 0.0-10.0 numeric scale.
    mapping = {
        "critical": "9.5",
        "high": "8.0",
        "medium": "5.5",
        "low": "3.0",
        "info": "0.0",
    }
    return mapping.get(f.severity.value, "0.0")


def _results(findings: List[Finding]) -> List[Dict]:
    results: List[Dict] = []
    for f in findings:
        uri = f.source or f"principal/{f.principal}"
        message = f.description
        if f.remediation:
            message += f"\nRemediation: {f.remediation}"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"name": f.principal, "kind": "resource"}
                        ],
                    }
                ],
                "properties": {
                    "principal": f.principal,
                    "actions": f.actions,
                    "path": f.path,
                },
            }
        )
    return results


def build_sarif(findings: List[Finding]) -> Dict:
    findings = sort_findings(findings)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "iam-pathfinder",
                        "version": __version__,
                        "informationUri": "https://github.com/kamalesh/iam-pathfinder",
                        "rules": _rules(findings),
                    }
                },
                "results": _results(findings),
            }
        ],
    }


def render_sarif(findings: List[Finding], indent: int = 2) -> str:
    return json.dumps(build_sarif(findings), indent=indent)
