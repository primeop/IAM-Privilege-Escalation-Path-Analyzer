"""Catalog of known IAM privilege-escalation techniques.

Each entry encodes a *publicly documented* misconfiguration pattern so the analyzer
can detect and report it for remediation. The patterns are drawn from well-known
defensive research (e.g. Rhino Security Labs' "AWS IAM Privilege Escalation Methods",
NCC Group's PMapper, Salesforce's Cloudsplaining).

A technique is matched when a principal is granted **all** actions in *every* group of
``requires``. ``requires`` is a list of action groups; within a group any one action
satisfies that group (logical OR), and all groups must be satisfied (logical AND).
This models combinations like ``iam:PassRole`` AND (``lambda:CreateFunction`` ...).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from .findings import Severity

RHINO = "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/"
CLOUDSPLAINING = "https://github.com/salesforce/cloudsplaining"
PMAPPER = "https://github.com/nccgroup/PMapper"


@dataclass(frozen=True)
class Technique:
    """A single privilege-escalation technique definition."""

    rule_id: str
    name: str
    severity: Severity
    # Each inner list is an OR-group; all groups must be satisfied (AND).
    requires: List[List[str]]
    description: str
    remediation: str
    references: List[str] = field(default_factory=lambda: [RHINO])

    @property
    def flat_actions(self) -> List[str]:
        out: List[str] = []
        for group in self.requires:
            out.extend(group)
        return out


# --- The catalog --------------------------------------------------------------

TECHNIQUES: List[Technique] = [
    # 1. Attach an admin managed policy to yourself.
    Technique(
        rule_id="PRIVESC_ATTACH_USER_POLICY",
        name="AttachUserPolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:AttachUserPolicy"]],
        description=(
            "Principal can attach any managed policy (e.g. AdministratorAccess) to a "
            "user, granting itself arbitrary permissions."
        ),
        remediation=(
            "Scope iam:AttachUserPolicy to specific users and constrain attachable "
            "policies with the iam:PolicyARN condition key, or remove the permission."
        ),
    ),
    # 2. Attach an admin policy to a controllable group.
    Technique(
        rule_id="PRIVESC_ATTACH_GROUP_POLICY",
        name="AttachGroupPolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:AttachGroupPolicy"]],
        description=(
            "Principal can attach a managed policy to a group it belongs to, "
            "escalating to that policy's permissions."
        ),
        remediation=(
            "Restrict iam:AttachGroupPolicy and constrain attachable policies with the "
            "iam:PolicyARN condition key."
        ),
    ),
    # 3. Attach an admin policy to an assumable role.
    Technique(
        rule_id="PRIVESC_ATTACH_ROLE_POLICY",
        name="AttachRolePolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:AttachRolePolicy"]],
        description=(
            "Principal can attach a managed policy to a role and (if it can assume the "
            "role) gain those permissions."
        ),
        remediation=(
            "Restrict iam:AttachRolePolicy to specific roles and constrain attachable "
            "policies with iam:PolicyARN."
        ),
    ),
    # 4-6. Inline policy injection.
    Technique(
        rule_id="PRIVESC_PUT_USER_POLICY",
        name="PutUserPolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:PutUserPolicy"]],
        description=(
            "Principal can write an inline policy on a user, granting arbitrary "
            "permissions to that user."
        ),
        remediation="Remove iam:PutUserPolicy or scope it to specific, low-value users.",
    ),
    Technique(
        rule_id="PRIVESC_PUT_GROUP_POLICY",
        name="PutGroupPolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:PutGroupPolicy"]],
        description=(
            "Principal can write an inline policy on a group, escalating every member "
            "(including itself)."
        ),
        remediation="Remove iam:PutGroupPolicy or scope it to specific groups.",
    ),
    Technique(
        rule_id="PRIVESC_PUT_ROLE_POLICY",
        name="PutRolePolicy",
        severity=Severity.CRITICAL,
        requires=[["iam:PutRolePolicy"]],
        description=(
            "Principal can write an inline policy on a role it can assume, granting "
            "itself arbitrary permissions."
        ),
        remediation="Remove iam:PutRolePolicy or scope it to specific roles.",
    ),
    # 7. Create a new version of a customer-managed policy.
    Technique(
        rule_id="PRIVESC_CREATE_POLICY_VERSION",
        name="CreatePolicyVersion",
        severity=Severity.CRITICAL,
        requires=[["iam:CreatePolicyVersion"]],
        description=(
            "Principal can create a new default version of a managed policy with "
            "expanded permissions for any identity using that policy."
        ),
        remediation=(
            "Restrict iam:CreatePolicyVersion to specific policy ARNs and review who "
            "can set default versions."
        ),
    ),
    # 8. Set an existing policy version as default.
    Technique(
        rule_id="PRIVESC_SET_DEFAULT_POLICY_VERSION",
        name="SetDefaultPolicyVersion",
        severity=Severity.HIGH,
        requires=[["iam:SetDefaultPolicyVersion"]],
        description=(
            "Principal can roll a managed policy back to a more permissive prior "
            "version that is still stored."
        ),
        remediation="Scope iam:SetDefaultPolicyVersion to specific policy ARNs.",
    ),
    # 9. Create access keys for another user.
    Technique(
        rule_id="PRIVESC_CREATE_ACCESS_KEY",
        name="CreateAccessKey",
        severity=Severity.HIGH,
        requires=[["iam:CreateAccessKey"]],
        description=(
            "Principal can mint long-lived access keys for a more-privileged user and "
            "authenticate as them."
        ),
        remediation=(
            "Scope iam:CreateAccessKey to the principal's own user with the "
            "${aws:username} condition, or remove it."
        ),
    ),
    # 10/11. Console login profile create/update.
    Technique(
        rule_id="PRIVESC_CREATE_LOGIN_PROFILE",
        name="CreateLoginProfile",
        severity=Severity.HIGH,
        requires=[["iam:CreateLoginProfile"]],
        description=(
            "Principal can set a console password for a user that lacks one and log in "
            "as that user."
        ),
        remediation="Scope iam:CreateLoginProfile to the principal's own user.",
    ),
    Technique(
        rule_id="PRIVESC_UPDATE_LOGIN_PROFILE",
        name="UpdateLoginProfile",
        severity=Severity.HIGH,
        requires=[["iam:UpdateLoginProfile"]],
        description=(
            "Principal can reset another user's console password and log in as them."
        ),
        remediation="Scope iam:UpdateLoginProfile to the principal's own user.",
    ),
    # 12. Add self to a privileged group.
    Technique(
        rule_id="PRIVESC_ADD_USER_TO_GROUP",
        name="AddUserToGroup",
        severity=Severity.HIGH,
        requires=[["iam:AddUserToGroup"]],
        description=(
            "Principal can add itself (or a controlled user) to a privileged group."
        ),
        remediation="Scope iam:AddUserToGroup to specific non-privileged groups.",
    ),
    # 13. Rewrite a role's trust policy so it can be assumed.
    Technique(
        rule_id="PRIVESC_UPDATE_ASSUME_ROLE_POLICY",
        name="UpdateAssumeRolePolicyAndAssume",
        severity=Severity.CRITICAL,
        requires=[["iam:UpdateAssumeRolePolicy"], ["sts:AssumeRole", "sts:AssumeRole*"]],
        description=(
            "Principal can rewrite a role's trust policy to trust itself, then assume "
            "the (often privileged) role."
        ),
        remediation=(
            "Separate iam:UpdateAssumeRolePolicy from sts:AssumeRole and scope both to "
            "specific roles."
        ),
    ),
    # 14. PassRole + run an EC2 instance with an instance profile.
    Technique(
        rule_id="PRIVESC_PASSROLE_EC2",
        name="PassRoleToEC2",
        severity=Severity.CRITICAL,
        requires=[["iam:PassRole"], ["ec2:RunInstances"]],
        description=(
            "Principal can launch an EC2 instance with a privileged instance profile "
            "and retrieve its credentials from instance metadata."
        ),
        remediation=(
            "Constrain iam:PassRole with iam:PassedToService=ec2.amazonaws.com and a "
            "specific role ARN; review who can RunInstances."
        ),
    ),
    # 15. PassRole + create & invoke a Lambda.
    Technique(
        rule_id="PRIVESC_PASSROLE_LAMBDA_INVOKE",
        name="PassRoleToNewLambdaThenInvoke",
        severity=Severity.CRITICAL,
        requires=[
            ["iam:PassRole"],
            ["lambda:CreateFunction"],
            ["lambda:InvokeFunction", "lambda:InvokeFunction*"],
        ],
        description=(
            "Principal can create a Lambda with a privileged execution role and invoke "
            "it to run arbitrary code with that role's permissions."
        ),
        remediation=(
            "Constrain iam:PassRole to specific roles with "
            "iam:PassedToService=lambda.amazonaws.com; restrict lambda:CreateFunction."
        ),
    ),
    # 16. PassRole + create Lambda + event-source mapping trigger.
    Technique(
        rule_id="PRIVESC_PASSROLE_LAMBDA_EVENTSOURCE",
        name="PassRoleToNewLambdaThenTrigger",
        severity=Severity.CRITICAL,
        requires=[
            ["iam:PassRole"],
            ["lambda:CreateFunction"],
            ["lambda:CreateEventSourceMapping"],
        ],
        description=(
            "Principal can create a Lambda with a privileged role and trigger it via an "
            "event-source mapping (e.g. DynamoDB stream) without InvokeFunction."
        ),
        remediation=(
            "Constrain iam:PassRole by service/role; restrict lambda:CreateFunction and "
            "lambda:CreateEventSourceMapping."
        ),
    ),
    # 17. Update existing Lambda code (already has a role).
    Technique(
        rule_id="PRIVESC_UPDATE_LAMBDA_CODE",
        name="EditExistingLambdaFunctionCode",
        severity=Severity.HIGH,
        requires=[["lambda:UpdateFunctionCode"]],
        description=(
            "Principal can overwrite the code of an existing Lambda that already has a "
            "privileged execution role, running arbitrary code as that role."
        ),
        remediation="Scope lambda:UpdateFunctionCode to specific, non-privileged functions.",
    ),
    # 18. PassRole + Glue dev endpoint.
    Technique(
        rule_id="PRIVESC_PASSROLE_GLUE",
        name="PassRoleToNewGlueDevEndpoint",
        severity=Severity.CRITICAL,
        requires=[["iam:PassRole"], ["glue:CreateDevEndpoint"]],
        description=(
            "Principal can create a Glue development endpoint with a privileged role and "
            "SSH in to use that role's credentials."
        ),
        remediation=(
            "Constrain iam:PassRole with iam:PassedToService=glue.amazonaws.com; restrict "
            "glue:CreateDevEndpoint."
        ),
    ),
    # 19. Update existing Glue dev endpoint (inject SSH key).
    Technique(
        rule_id="PRIVESC_UPDATE_GLUE_DEV_ENDPOINT",
        name="UpdateExistingGlueDevEndpoint",
        severity=Severity.HIGH,
        requires=[["glue:UpdateDevEndpoint"]],
        description=(
            "Principal can inject a public SSH key into an existing Glue dev endpoint "
            "and access the privileged role attached to it."
        ),
        remediation="Scope glue:UpdateDevEndpoint to specific endpoints.",
    ),
    # 20. PassRole + CloudFormation stack.
    Technique(
        rule_id="PRIVESC_PASSROLE_CLOUDFORMATION",
        name="PassRoleToCloudFormation",
        severity=Severity.CRITICAL,
        requires=[["iam:PassRole"], ["cloudformation:CreateStack"]],
        description=(
            "Principal can create a CloudFormation stack with a privileged role, letting "
            "the stack perform privileged actions on its behalf."
        ),
        remediation=(
            "Constrain iam:PassRole with iam:PassedToService=cloudformation.amazonaws.com; "
            "restrict cloudformation:CreateStack."
        ),
    ),
    # 21. PassRole + Data Pipeline.
    Technique(
        rule_id="PRIVESC_PASSROLE_DATAPIPELINE",
        name="PassRoleToNewDataPipeline",
        severity=Severity.HIGH,
        requires=[
            ["iam:PassRole"],
            ["datapipeline:CreatePipeline"],
            ["datapipeline:PutPipelineDefinition"],
        ],
        description=(
            "Principal can create a Data Pipeline with a privileged role and run "
            "arbitrary commands through it."
        ),
        remediation="Constrain iam:PassRole by service; restrict datapipeline actions.",
    ),
    # 22. PassRole + SageMaker notebook.
    Technique(
        rule_id="PRIVESC_PASSROLE_SAGEMAKER",
        name="PassRoleToSageMakerNotebook",
        severity=Severity.HIGH,
        requires=[
            ["iam:PassRole"],
            ["sagemaker:CreateNotebookInstance"],
            ["sagemaker:CreatePresignedNotebookInstanceUrl"],
        ],
        description=(
            "Principal can create a SageMaker notebook with a privileged role and open a "
            "presigned URL to use that role's credentials."
        ),
        remediation=(
            "Constrain iam:PassRole with iam:PassedToService=sagemaker.amazonaws.com; "
            "restrict the sagemaker actions."
        ),
    ),
]


def technique_by_id(rule_id: str) -> Technique:
    for t in TECHNIQUES:
        if t.rule_id == rule_id:
            return t
    raise KeyError(rule_id)
