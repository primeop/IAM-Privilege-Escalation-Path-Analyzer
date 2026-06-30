from iam_pathfinder.checks import check_privesc, check_trust, check_wildcards
from iam_pathfinder.findings import Severity
from iam_pathfinder.loader import load_principal_from_obj
from iam_pathfinder.models import PolicyDocument, Principal


def _identity(actions, resource="*"):
    return Principal(
        name="t",
        kind="identity",
        policy=PolicyDocument.from_dict(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": actions, "Resource": resource}
                ],
            }
        ),
    )


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_wildcard_admin_detected():
    findings = check_wildcards(_identity("*"))
    assert "WILDCARD_ADMIN_ACTION" in _rule_ids(findings)
    assert any(f.severity is Severity.CRITICAL for f in findings)


def test_service_wildcard_iam_is_critical():
    findings = check_wildcards(_identity("iam:*"))
    f = next(f for f in findings if f.rule_id == "WILDCARD_SERVICE_ACTION")
    assert f.severity is Severity.CRITICAL


def test_partial_wildcard_detected():
    findings = check_wildcards(_identity("s3:Get*"))
    assert "WILDCARD_PARTIAL_ACTION" in _rule_ids(findings)


def test_privesc_attach_user_policy():
    findings = check_privesc(_identity(["iam:AttachUserPolicy"]))
    assert "PRIVESC_ATTACH_USER_POLICY" in _rule_ids(findings)


def test_privesc_passrole_lambda_requires_all_groups():
    # Only PassRole -> should NOT fire the lambda-invoke technique.
    only_passrole = check_privesc(_identity(["iam:PassRole"]))
    assert "PRIVESC_PASSROLE_LAMBDA_INVOKE" not in _rule_ids(only_passrole)

    # PassRole + CreateFunction + InvokeFunction -> fires.
    full = check_privesc(
        _identity(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
    )
    assert "PRIVESC_PASSROLE_LAMBDA_INVOKE" in _rule_ids(full)


def test_privesc_via_service_wildcard():
    # iam:* should subsume AttachUserPolicy etc.
    findings = check_privesc(_identity(["iam:*"]))
    ids = _rule_ids(findings)
    assert "PRIVESC_ATTACH_USER_POLICY" in ids
    assert "PRIVESC_CREATE_POLICY_VERSION" in ids


def test_update_assume_role_needs_assume_too():
    no_assume = check_privesc(_identity(["iam:UpdateAssumeRolePolicy"]))
    assert "PRIVESC_UPDATE_ASSUME_ROLE_POLICY" not in _rule_ids(no_assume)

    both = check_privesc(
        _identity(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"])
    )
    assert "PRIVESC_UPDATE_ASSUME_ROLE_POLICY" in _rule_ids(both)


def test_trust_wildcard_principal_critical():
    p = load_principal_from_obj(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                }
            ],
        },
        "trust.json",
    )
    findings = check_trust(p)
    f = next(f for f in findings if f.rule_id == "TRUST_WILDCARD_PRINCIPAL")
    assert f.severity is Severity.CRITICAL


def test_trust_wildcard_with_condition_downgraded():
    p = load_principal_from_obj(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRole",
                    "Condition": {
                        "StringEquals": {"aws:PrincipalOrgID": "o-abc123"}
                    },
                }
            ],
        },
        "trust.json",
    )
    findings = check_trust(p)
    f = next(f for f in findings if f.rule_id == "TRUST_WILDCARD_PRINCIPAL")
    assert f.severity is Severity.HIGH


def test_clean_scoped_policy_has_no_privesc():
    p = _identity(["s3:GetObject"], resource="arn:aws:s3:::b/*")
    assert check_privesc(p) == []
