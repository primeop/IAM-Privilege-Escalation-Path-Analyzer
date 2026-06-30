"""Wildcard and over-broad permission checks on identity policies."""

from __future__ import annotations

from typing import List

from ..findings import Finding, Severity
from ..matching import is_wildcarded, resource_is_wildcard
from ..models import Principal


# Service-level wildcards that are especially dangerous because the service can be
# used to reach other principals or data.
SENSITIVE_WILDCARD_SERVICES = {
    "iam": Severity.CRITICAL,
    "sts": Severity.HIGH,
    "s3": Severity.HIGH,
    "kms": Severity.HIGH,
    "secretsmanager": Severity.HIGH,
    "ec2": Severity.MEDIUM,
    "lambda": Severity.MEDIUM,
}


def _service_of(action: str) -> str:
    return action.split(":", 1)[0].lower() if ":" in action else action.lower()


def check_wildcards(principal: Principal) -> List[Finding]:
    findings: List[Finding] = []
    if principal.policy is None:
        return findings

    for stmt in principal.policy.allow_statements():
        wildcard_resource = any(resource_is_wildcard(r) for r in stmt.resources)

        for action in stmt.actions:
            # Full admin: Action "*".
            if action.strip() == "*":
                scope_phrase = 'Resource "*"' if wildcard_resource else "its resource scope"
                findings.append(
                    Finding(
                        rule_id="WILDCARD_ADMIN_ACTION",
                        title='Statement grants all actions ("Action": "*")',
                        severity=Severity.CRITICAL,
                        principal=principal.name,
                        description=(
                            "An Allow statement grants every action. Combined with "
                            f"{scope_phrase} this is effectively administrator access."
                        ),
                        remediation=(
                            "Replace the wildcard with the specific actions the "
                            "principal needs (least privilege)."
                        ),
                        actions=[action],
                        source=principal.source,
                        metadata={"sid": stmt.sid, "resource_wildcard": wildcard_resource},
                    )
                )
                continue

            if not is_wildcarded(action):
                continue

            service = _service_of(action)
            # Service-wide wildcard like "iam:*".
            if action.endswith(":*") or action == f"{service}:*":
                sev = SENSITIVE_WILDCARD_SERVICES.get(service, Severity.MEDIUM)
                # Service-wide IAM/STS wildcards usually subsume priv-esc actions.
                findings.append(
                    Finding(
                        rule_id="WILDCARD_SERVICE_ACTION",
                        title=f'Service-wide wildcard "{action}"',
                        severity=sev,
                        principal=principal.name,
                        description=(
                            f"All actions in the {service} service are granted via "
                            f'"{action}". Sensitive services like iam/sts/kms should '
                            "never be fully wildcarded."
                        ),
                        remediation=(
                            f"Enumerate only the required {service} actions instead of "
                            f'"{action}".'
                        ),
                        actions=[action],
                        source=principal.source,
                        metadata={"sid": stmt.sid, "service": service},
                    )
                )
            else:
                # Partial wildcard like "iam:Create*".
                findings.append(
                    Finding(
                        rule_id="WILDCARD_PARTIAL_ACTION",
                        title=f'Partial action wildcard "{action}"',
                        severity=Severity.LOW
                        if service not in SENSITIVE_WILDCARD_SERVICES
                        else Severity.MEDIUM,
                        principal=principal.name,
                        description=(
                            f'"{action}" expands to multiple actions and may grant more '
                            "than intended."
                        ),
                        remediation="List concrete actions rather than a wildcard prefix.",
                        actions=[action],
                        source=principal.source,
                        metadata={"sid": stmt.sid, "service": service},
                    )
                )

        # Resource "*" on a non-admin statement is worth a low-severity note.
        if wildcard_resource and not any(a.strip() == "*" for a in stmt.actions):
            findings.append(
                Finding(
                    rule_id="WILDCARD_RESOURCE",
                    title='Statement uses "Resource": "*"',
                    severity=Severity.LOW,
                    principal=principal.name,
                    description=(
                        "Actions are granted against all resources. Where the API "
                        "supports resource-level permissions, scope them down."
                    ),
                    remediation="Restrict Resource to specific ARNs where supported.",
                    actions=list(stmt.actions),
                    source=principal.source,
                    metadata={"sid": stmt.sid},
                )
            )

    return findings
