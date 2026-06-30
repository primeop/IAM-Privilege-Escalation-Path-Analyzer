import os

from iam_pathfinder.engine import analyze
from iam_pathfinder.graph import analyze_paths, build_edges
from iam_pathfinder.loader import load_file

SAMPLES = os.path.join(
    os.path.dirname(__file__), "..", "samples", "vulnerable", "chained-path.json"
)


def _load_chain():
    return load_file(SAMPLES)


def test_edges_include_assume_and_policy_write():
    principals = _load_chain()
    edges = build_edges(principals)
    kinds = {(e.src, e.dst, e.kind) for e in edges}
    assert ("developer", "deploy-role", "assume-role") in kinds
    # deploy-role can AttachRolePolicy onto org-admin (policy-write edge).
    assert any(e.src == "deploy-role" and e.kind == "policy-write" for e in edges)


def test_chained_path_to_admin_detected():
    principals = _load_chain()
    findings = analyze_paths(principals)
    chained = [f for f in findings if f.rule_id == "PRIVESC_CHAINED_PATH"]
    assert chained, "expected a chained escalation finding"
    # developer should be able to reach the admin role.
    starts = {f.principal for f in chained}
    assert "developer" in starts


def test_no_admin_means_no_chain():
    principals = _load_chain()
    # Strip admin wildcard from org-admin so no admin target exists.
    for p in principals:
        if p.name == "org-admin":
            p.policy.statements[0].actions = ["s3:GetObject"]
    findings = analyze_paths(principals)
    assert [f for f in findings if f.rule_id == "PRIVESC_CHAINED_PATH"] == []


def test_engine_combines_all_checks():
    principals = _load_chain()
    findings = analyze(principals)
    ids = {f.rule_id for f in findings}
    # Single-principal privesc on deploy-role + chained path both present.
    assert "PRIVESC_ATTACH_ROLE_POLICY" in ids
    assert "PRIVESC_CHAINED_PATH" in ids
