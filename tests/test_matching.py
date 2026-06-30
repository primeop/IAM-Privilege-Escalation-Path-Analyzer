from iam_pathfinder.matching import (
    action_matches,
    any_action_matches,
    granted_targets,
    is_wildcarded,
    resource_is_wildcard,
)


def test_exact_match_case_insensitive():
    assert action_matches("iam:PassRole", "iam:passrole")
    assert action_matches("IAM:PassRole", "iam:PassRole")


def test_star_matches_everything():
    assert action_matches("*", "iam:PassRole")
    assert action_matches("*", "s3:GetObject")


def test_service_wildcard():
    assert action_matches("iam:*", "iam:CreateUser")
    assert not action_matches("iam:*", "s3:GetObject")


def test_prefix_wildcard():
    assert action_matches("iam:Create*", "iam:CreateAccessKey")
    assert not action_matches("iam:Create*", "iam:DeleteUser")


def test_any_action_matches():
    granted = ["s3:GetObject", "iam:PassRole"]
    assert any_action_matches(granted, "iam:PassRole")
    assert not any_action_matches(granted, "iam:CreateUser")


def test_granted_targets_subset():
    granted = ["iam:*"]
    targets = ["iam:CreateUser", "s3:GetObject", "iam:PassRole"]
    assert granted_targets(granted, targets) == ["iam:CreateUser", "iam:PassRole"]


def test_is_wildcarded():
    assert is_wildcarded("iam:*")
    assert is_wildcarded("iam:Create?")
    assert not is_wildcarded("iam:PassRole")


def test_resource_is_wildcard():
    assert resource_is_wildcard("*")
    assert not resource_is_wildcard("arn:aws:s3:::bucket")
