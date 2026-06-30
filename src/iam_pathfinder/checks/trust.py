"""Trust-relationship checks on assume-role / resource policies."""

from __future__ import annotations

from typing import List

from ..findings import Finding, Severity
from ..models import Principal, Statement


def _condition_constrains_principal(stmt: Statement) -> bool:
    """Heuristic: does a condition meaningfully narrow a broad principal?

    Keys like sts:ExternalId, aws:SourceArn, aws:SourceAccount, aws:PrincipalOrgID,
    or aws:PrincipalArn turn an otherwise broad trust into a scoped one.
    """
    constraining = {
        "sts:externalid",
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:principalorgid",
        "aws:principalarn",
        "aws:principalaccount",
    }
    for _operator, kv in stmt.condition.items():
        if not isinstance(kv, dict):
            continue
        for key in kv:
            if key.lower() in constraining:
                return True
    return False


def check_trust(principal: Principal) -> List[Finding]:
    findings: List[Finding] = []
    if principal.trust is None:
        return findings

    for stmt in principal.trust.allow_statements():
        # Only assume-role-style actions are relevant for trust escalation.
        assume_actions = [a for a in stmt.actions if a.lower().startswith("sts:assume")]
        is_assume = (not stmt.actions) or bool(assume_actions) or any(
            a.strip() == "*" for a in stmt.actions
        )
        if not is_assume:
            continue

        constrained = _condition_constrains_principal(stmt)

        for ptype, pvals in stmt.principals.items():
            for pval in pvals:
                # Wildcard principal: anyone can assume.
                if pval.strip() == "*":
                    findings.append(
                        Finding(
                            rule_id="TRUST_WILDCARD_PRINCIPAL",
                            title="Trust policy allows any principal to assume the role",
                            severity=Severity.HIGH if constrained else Severity.CRITICAL,
                            principal=principal.name,
                            description=(
                                'The trust policy permits Principal "*". '
                                + (
                                    "A condition narrows it, but verify the condition is "
                                    "sufficient."
                                    if constrained
                                    else "With no constraining condition, any AWS "
                                    "principal (potentially cross-account) can assume "
                                    "this role."
                                )
                            ),
                            remediation=(
                                "Replace the wildcard principal with specific trusted "
                                "account or role ARNs, and add sts:ExternalId / "
                                "aws:SourceArn conditions where applicable."
                            ),
                            actions=assume_actions or ["sts:AssumeRole"],
                            source=principal.source,
                            metadata={"principal_type": ptype, "conditioned": constrained},
                        )
                    )
                    continue

                # Root principal of an account: trusts the entire account.
                if pval.endswith(":root") and ptype.lower() == "aws":
                    findings.append(
                        Finding(
                            rule_id="TRUST_ACCOUNT_ROOT_PRINCIPAL",
                            title="Trust policy trusts an entire account (:root)",
                            severity=Severity.MEDIUM if constrained else Severity.HIGH,
                            principal=principal.name,
                            description=(
                                f'Principal "{pval}" trusts every identity in that '
                                "account, not a specific role/user."
                            ),
                            remediation=(
                                "Trust specific role/user ARNs instead of the account "
                                "root, and add a condition (ExternalId/SourceArn)."
                            ),
                            actions=assume_actions or ["sts:AssumeRole"],
                            source=principal.source,
                            metadata={"principal_type": ptype, "conditioned": constrained},
                        )
                    )

                # Service principal that can be abused for confused-deputy without
                # a SourceArn/SourceAccount condition.
                if ptype.lower() == "service" and not constrained:
                    findings.append(
                        Finding(
                            rule_id="TRUST_SERVICE_NO_CONDITION",
                            title=f'Service trust "{pval}" lacks a confused-deputy guard',
                            severity=Severity.LOW,
                            principal=principal.name,
                            description=(
                                f"The role trusts service {pval} without an "
                                "aws:SourceArn / aws:SourceAccount condition, leaving it "
                                "open to confused-deputy abuse."
                            ),
                            remediation=(
                                "Add aws:SourceArn / aws:SourceAccount conditions scoping "
                                "the service principal to expected callers."
                            ),
                            actions=assume_actions or ["sts:AssumeRole"],
                            source=principal.source,
                            metadata={"principal_type": ptype},
                        )
                    )

    return findings
