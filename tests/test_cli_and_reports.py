import json
import os

import pytest

from iam_pathfinder.cli import main
from iam_pathfinder.engine import analyze
from iam_pathfinder.loader import load_paths
from iam_pathfinder.report import render_json, render_sarif, render_text

VULN_DIR = os.path.join(os.path.dirname(__file__), "..", "samples", "vulnerable")
CLEAN_DIR = os.path.join(os.path.dirname(__file__), "..", "samples", "clean")


def test_json_report_is_valid_and_structured():
    findings = analyze(load_paths([VULN_DIR]))
    doc = json.loads(render_json(findings))
    assert doc["tool"] == "iam-pathfinder"
    assert doc["summary"]["total"] == len(findings)
    assert doc["summary"]["by_severity"]["critical"] >= 1


def test_sarif_report_is_valid_sarif():
    findings = analyze(load_paths([VULN_DIR]))
    doc = json.loads(render_sarif(findings))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "iam-pathfinder"
    # Every result references a defined rule.
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids


def test_text_report_no_color_renders():
    findings = analyze(load_paths([VULN_DIR]))
    out = render_text(findings, color=False)
    assert "IAM Pathfinder" in out
    assert "\033[" not in out  # no ANSI when color disabled


def test_clean_samples_have_no_high_findings():
    findings = analyze(load_paths([CLEAN_DIR]))
    highs = [f for f in findings if f.severity.rank >= 3]
    assert highs == [], f"unexpected high-severity findings: {[f.rule_id for f in highs]}"


def test_cli_exit_code_fail_on_high(capsys):
    rc = main([VULN_DIR, "--format", "json"])
    captured = capsys.readouterr()
    assert rc == 1  # critical/high findings present
    assert '"tool": "iam-pathfinder"' in captured.out


def test_cli_exit_zero_on_clean(capsys):
    rc = main([CLEAN_DIR, "--format", "json", "--fail-on", "high"])
    assert rc == 0


def test_cli_min_severity_filter(capsys):
    main([VULN_DIR, "--format", "json", "--min-severity", "critical"])
    doc = json.loads(capsys.readouterr().out)
    assert all(f["severity"] == "critical" for f in doc["findings"])


def test_cli_missing_path_errors(capsys):
    rc = main(["/nonexistent/path.json"])
    assert rc == 2
