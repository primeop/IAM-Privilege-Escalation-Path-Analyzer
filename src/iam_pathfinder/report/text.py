"""Human-readable terminal report."""

from __future__ import annotations

from typing import Dict, List

from ..findings import Finding, Severity, sort_findings

_COLORS = {
    Severity.CRITICAL: "\033[1;91m",
    Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[94m",
    Severity.INFO: "\033[90m",
}
_RESET = "\033[0m"


def _c(text: str, sev: Severity, color: bool) -> str:
    if not color:
        return text
    return f"{_COLORS[sev]}{text}{_RESET}"


def render_text(findings: List[Finding], color: bool = True) -> str:
    findings = sort_findings(findings)
    lines: List[str] = []
    lines.append("IAM Pathfinder — analysis report")
    lines.append("=" * 60)

    if not findings:
        lines.append("No findings. ✓")
        return "\n".join(lines)

    counts: Dict[Severity, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    summary = "  ".join(
        _c(f"{sev.value.upper()}: {counts.get(sev, 0)}", sev, color)
        for sev in [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFO,
        ]
        if counts.get(sev)
    )
    lines.append(f"Findings: {len(findings)}    {summary}")
    lines.append("")

    for i, f in enumerate(findings, 1):
        tag = _c(f"[{f.severity.value.upper()}]", f.severity, color)
        lines.append(f"{i}. {tag} {f.title}")
        lines.append(f"     rule:        {f.rule_id}")
        lines.append(f"     principal:   {f.principal}")
        if f.source:
            lines.append(f"     source:      {f.source}")
        if f.actions:
            lines.append(f"     actions:     {', '.join(f.actions)}")
        lines.append(f"     detail:      {f.description}")
        if f.path:
            lines.append("     path:")
            for step in f.path:
                lines.append(f"                  - {step}")
        if f.remediation:
            lines.append(f"     remediation: {f.remediation}")
        if f.references:
            lines.append(f"     references:  {', '.join(f.references)}")
        lines.append("")

    return "\n".join(lines)
