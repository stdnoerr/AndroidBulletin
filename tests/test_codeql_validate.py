"""Tests for absp.codeql.validate — manifest loading + report rendering.

We don't actually build CodeQL DBs (heavyweight). The test mocks the
inner build_database + run_query so we can verify:
  - manifest with calibration CVEs round-trips
  - validate_one correctly classifies the synthetic SARIF results
  - report markdown lists per-Qn recall + post-fix-clean
"""
from __future__ import annotations

import json
import yaml
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from absp.codeql.validate import (
    _load_manifest, _render_markdown,
    CalibrationCVE, CVEValidationResult,
    validate_one, validate_all,
)


def _write_manifest(path: Path, queries: dict) -> None:
    path.write_text(yaml.safe_dump({"schema_version": 1, "queries": queries}))


def test_load_manifest_missing_returns_empty_buckets(tmp_path):
    m = _load_manifest(tmp_path / "absent.yml")
    assert "Q1" in m
    assert m["Q1"] == []


def test_load_manifest_with_one_q1_entry(tmp_path):
    p = tmp_path / "m.yml"
    _write_manifest(p, {
        "Q1": [{
            "cve": "CVE-2024-43093",
            "project": "platform/frameworks/base",
            "fix_sha": "a" * 40,
            "parent_sha": "b" * 40,
            "sink_file": "frameworks-base/services/.../PackageInstallerSession.java",
            "sink_line": 1904,
        }],
    })
    m = _load_manifest(p)
    assert len(m["Q1"]) == 1
    assert m["Q1"][0].cve == "CVE-2024-43093"
    assert m["Q1"][0].sink_line == 1904


def test_load_manifest_warns_on_unknown_query_id(tmp_path):
    p = tmp_path / "m.yml"
    _write_manifest(p, {
        "Q99": [{"cve": "CVE-2024-1", "project": "p", "fix_sha": "x",
                 "parent_sha": "y", "sink_file": "f", "sink_line": 1}],
    })
    m = _load_manifest(p)
    # Unknown buckets are silently dropped; all known buckets stay empty.
    assert m["Q1"] == []
    assert "Q99" not in m


def test_render_markdown_summarises_recall_and_clean():
    results = {
        "Q1": [
            CVEValidationResult(cve="CVE-2024-43093", query_id="Q1",
                                pre_fix_hits=1, pre_fix_hit_at_sink=True,
                                post_fix_hits=0, post_fix_hit_at_sink=False),
            CVEValidationResult(cve="CVE-2024-X", query_id="Q1",
                                pre_fix_hits=2, pre_fix_hit_at_sink=True,
                                post_fix_hits=1, post_fix_hit_at_sink=True),
        ],
        "Q4": [],
        "Q5": [],
        "Q6": [],
    }
    md = _render_markdown(results, Path("scripts/codeql_litmus.yml"))
    # Q1: 2 CVEs, 2 recall hits, 1 post-fix-clean
    assert "| Q1 | 2 | 2 | 1 | 0 |" in md
    # Q4 (and any empty bucket): 0 CVEs / 0 hits
    assert "| Q4 | 0 | 0 | 0 | 0 |" in md
    # Q2/Q3 are reserved-unused — should NOT appear in the report at all.
    assert "| Q2 |" not in md
    assert "| Q3 |" not in md
    # Per-CVE table for Q1
    assert "CVE-2024-43093" in md


def test_validate_one_with_mocked_internals(tmp_path):
    """validate_one mocked: build_db + run_query_on_db + parse_sarif return
    known values; assert pre/post-fix classification is correct."""
    cve = CalibrationCVE(
        cve="CVE-2024-43093",
        project="platform/frameworks/base",
        fix_sha="a" * 40,
        parent_sha="b" * 40,
        sink_file="X.java",
        sink_line=100,
    )
    workspace = tmp_path / "ws"

    with patch("absp.codeql.validate._checkout_into", return_value=True), \
         patch("absp.codeql.validate._build_db", return_value=True), \
         patch("absp.codeql.validate._run_query_on_db", return_value=(1, [tmp_path / "sarif.sarif"])), \
         patch("absp.codeql.validate.parse_sarif") as ps:
        from absp.codeql.run import SarifFinding
        # First parse_sarif call (pre-fix hit-at-sink check) -> hit at sink.
        # Second (post-fix hit-at-sink) -> no hit at sink.
        ps.side_effect = [
            [SarifFinding(query_id="Q1", rule_id="r",
                          file="services/X.java", line=100,
                          end_line=100, message="hit")],
            [],  # post-fix clean
        ]
        res = validate_one(cve, "Q1", workspace=workspace)
        assert res.pre_fix_hit_at_sink is True
        assert res.post_fix_hit_at_sink is False
        assert res.error is None


def test_validate_one_q1b_delegation_case(tmp_path):
    """Q1.b delegation case: pre-fix SARIF reports a hit in the SAME file
    as sink_file (the override declarer), even though the actual `new File`
    lives in a same-class helper. Validate that the path-suffix match
    (endswith) handles this."""
    cve = CalibrationCVE(
        cve="CVE-2023-40127",
        project="platform/packages/providers/MediaProvider",
        fix_sha="c" * 40,
        parent_sha="d" * 40,
        sink_file="src/com/android/providers/media/MediaProvider.java",
        sink_line=0,  # TBD; endswith match should still fire
        variant="Q1.b",
    )
    workspace = tmp_path / "ws"
    with patch("absp.codeql.validate._checkout_into", return_value=True), \
         patch("absp.codeql.validate._build_db", return_value=True), \
         patch("absp.codeql.validate._run_query_on_db", return_value=(1, [tmp_path / "sarif.sarif"])), \
         patch("absp.codeql.validate.parse_sarif") as ps:
        from absp.codeql.run import SarifFinding
        ps.side_effect = [
            [SarifFinding(query_id="Q1", rule_id="r",
                          file="src/com/android/providers/media/MediaProvider.java",
                          line=12345, end_line=12345, message="hit Q1.b")],
            [],
        ]
        res = validate_one(cve, "Q1", workspace=workspace)
        assert res.pre_fix_hit_at_sink is True


def test_validate_one_held_out_propagates(tmp_path):
    cve = CalibrationCVE(
        cve="CVE-X", project="p", fix_sha="x"*40, parent_sha="y"*40,
        sink_file="f.java", sink_line=0, held_out=True,
    )
    with patch("absp.codeql.validate._checkout_into", return_value=True), \
         patch("absp.codeql.validate._build_db", return_value=True), \
         patch("absp.codeql.validate._run_query_on_db", return_value=(0, [tmp_path / "sarif.sarif"])), \
         patch("absp.codeql.validate.parse_sarif", return_value=[]):
        res = validate_one(cve, "Q1", workspace=tmp_path)
        assert res.held_out is True
