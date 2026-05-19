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
    _shared_post_db_for, _project_tag_sha, _fix_is_ancestor_of,
    _fix_in_tree_at, _commit_author_date,
    _paths_at_sink_file, _pre_only_paths,
    CalibrationCVE, CVEValidationResult,
    validate_one, validate_all,
    PRODUCTION_DB_PROJECTS, PRODUCTION_TAG,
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


# ---------------------------------------------------------------------------
# Shared-production-DB optimisation (PR 4.6 follow-up — 2026-05-19)
# ---------------------------------------------------------------------------

def test_shared_post_db_rejects_unsupported_project(tmp_path):
    """Projects outside `PRODUCTION_DB_PROJECTS` fall back to per-CVE
    post.db build because the production DB only covers
    `platform/frameworks/base` under the current data/aosp/ layout."""
    cve = CalibrationCVE(
        cve="CVE-1", project="platform/packages/providers/MediaProvider",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    assert _shared_post_db_for(cve) is None


def test_shared_post_db_rejects_missing_production_db(tmp_path):
    """When `data/codeql/<tag>/` does not exist, fall back to per-CVE
    post-fix build."""
    cve = CalibrationCVE(
        cve="CVE-2", project="platform/frameworks/base",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    with patch("absp.codeql.validate.DB_ROOT", tmp_path / "absent"):
        with patch("absp.codeql.validate._fix_in_tree_at",
                   return_value=True):
            assert _shared_post_db_for(cve) is None


def test_shared_post_db_rejects_fix_not_in_tag(tmp_path):
    """When the fix is NOT in the tree at the production tag (newer
    CVE than the tag), fall back to per-CVE post-fix build."""
    cve = CalibrationCVE(
        cve="CVE-3", project="platform/frameworks/base",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    (tmp_path / "android-16.0.0_r4").mkdir()
    with patch("absp.codeql.validate.DB_ROOT", tmp_path):
        with patch("absp.codeql.validate._fix_in_tree_at",
                   return_value=False):
            assert _shared_post_db_for(cve) is None


def test_shared_post_db_returns_production_path_when_applicable(tmp_path):
    """Happy path: project in PRODUCTION_DB_PROJECTS, DB exists, fix is
    in tree at the production tag — return the production DB path."""
    cve = CalibrationCVE(
        cve="CVE-4", project="platform/frameworks/base",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    db_root = tmp_path / "codeql"
    (db_root / "android-16.0.0_r4").mkdir(parents=True)
    with patch("absp.codeql.validate.DB_ROOT", db_root), \
         patch("absp.codeql.validate._fix_in_tree_at",
               return_value=True):
        result = _shared_post_db_for(cve)
        assert result == db_root / "android-16.0.0_r4"


def test_fix_in_tree_at_accepts_direct_ancestor(tmp_path):
    """Strict-ancestor route — fix is reachable from tag directly."""
    with patch("absp.codeql.validate._project_tag_sha",
               return_value="d" * 40), \
         patch("absp.codeql.validate._fix_is_ancestor_of",
               return_value=True):
        assert _fix_in_tree_at("platform/frameworks/base",
                               "a" * 40, "android-16.0.0_r4") is True


def test_fix_in_tree_at_accepts_cherry_pick_by_date_margin(tmp_path):
    """Cherry-pick route — ancestry fails but the fix's author-date is
    older than tag's by ≥ CHERRY_PICK_MARGIN_DAYS. This is the common
    case for AOSP security fixes (security branch → release tag with a
    fresh commit SHA preserving author-date)."""
    import datetime as dt
    fix_date = dt.datetime(2024, 1, 1, tzinfo=dt.UTC)
    tag_date = dt.datetime(2025, 11, 7, tzinfo=dt.UTC)  # ≈ r4

    def _cad(project, sha):
        return fix_date if sha == "a" * 40 else tag_date

    with patch("absp.codeql.validate._project_tag_sha",
               return_value="d" * 40), \
         patch("absp.codeql.validate._fix_is_ancestor_of",
               return_value=False), \
         patch("absp.codeql.validate._commit_author_date",
               side_effect=_cad):
        assert _fix_in_tree_at("platform/frameworks/base",
                               "a" * 40, "android-16.0.0_r4") is True


def test_fix_in_tree_at_rejects_recent_fix_with_no_margin(tmp_path):
    """A fix dated AFTER (or just barely before) the tag is rejected —
    the cherry-pick can't have happened yet."""
    import datetime as dt
    fix_date = dt.datetime(2025, 11, 1, tzinfo=dt.UTC)  # 6 days before tag
    tag_date = dt.datetime(2025, 11, 7, tzinfo=dt.UTC)

    def _cad(project, sha):
        return fix_date if sha == "a" * 40 else tag_date

    with patch("absp.codeql.validate._project_tag_sha",
               return_value="d" * 40), \
         patch("absp.codeql.validate._fix_is_ancestor_of",
               return_value=False), \
         patch("absp.codeql.validate._commit_author_date",
               side_effect=_cad):
        assert _fix_in_tree_at("platform/frameworks/base",
                               "a" * 40, "android-16.0.0_r4") is False


def test_validate_one_uses_shared_post_db_skips_post_build(tmp_path):
    """When the production DB is applicable, `validate_one` must NOT
    call _checkout_into / _build_db for the post-fix phase. The pre-fix
    side still gets exactly one checkout + one build."""
    cve = CalibrationCVE(
        cve="CVE-5", project="platform/frameworks/base",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    workspace = tmp_path / "ws"
    db_root = tmp_path / "codeql"
    (db_root / "android-16.0.0_r4").mkdir(parents=True)

    with patch("absp.codeql.validate._checkout_into",
               return_value=True) as ck, \
         patch("absp.codeql.validate._build_db",
               return_value=True) as bd, \
         patch("absp.codeql.validate._run_query_on_db",
               return_value=(0, [tmp_path / "s.sarif"])), \
         patch("absp.codeql.validate.parse_sarif", return_value=[]), \
         patch("absp.codeql.validate.DB_ROOT", db_root), \
         patch("absp.codeql.validate._fix_in_tree_at",
               return_value=True):
        res = validate_one(cve, "Q1", workspace=workspace)
        assert res.error is None
        # Exactly one checkout (pre-fix) + one build (pre-fix). Post is
        # served by the production DB.
        assert ck.call_count == 1, \
            f"expected 1 checkout, got {ck.call_count}: {ck.call_args_list}"
        assert bd.call_count == 1, \
            f"expected 1 build, got {bd.call_count}: {bd.call_args_list}"


# ---------------------------------------------------------------------------
# PR 4.6.1 — path-level acceptance from path-problem SARIF
# ---------------------------------------------------------------------------

def _write_pathproblem_sarif(path: Path, results: list[dict]) -> None:
    """Helper: write a minimal SARIF v2 with one run, given results
    each shaped {entry, file, line}. Mirrors the layout CT1 emits."""
    sarif = {"version": "2.1.0", "runs": [{"results": []}]}
    for r in results:
        sarif["runs"][0]["results"].append({
            "ruleId": "absp/control-transfer-no-caller-consumption",
            "message": {"text": f"CT1: ... from {r['entry']} via ..."},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r["file"]},
                    "region": {"startLine": r["line"]},
                },
            }],
            "codeFlows": [{"threadFlows": [{"locations": []}]}],
        })
    path.write_text(json.dumps(sarif))


def test_paths_at_sink_file_extracts_entry_and_line(tmp_path):
    """`_paths_at_sink_file` parses the 'from X::Y' tag from message
    text and the sink line from the result's first location."""
    sarif = tmp_path / "ct1.sarif"
    _write_pathproblem_sarif(sarif, [
        {"entry": "ATMS::startNextMatchingActivity",
         "file": "services/core/.../ActivityTaskManagerService.java",
         "line": 1100},
        {"entry": "ATMS::startActivity",
         "file": "services/core/.../ActivityTaskManagerService.java",
         "line": 1100},
        # Wrong file — should be filtered out.
        {"entry": "Other::method",
         "file": "services/core/.../OtherFile.java",
         "line": 200},
    ])
    paths = _paths_at_sink_file(
        [sarif], "ActivityTaskManagerService.java", 0)
    assert paths == {
        ("ATMS::startNextMatchingActivity", 1100),
        ("ATMS::startActivity", 1100),
    }


def test_paths_at_sink_file_line_window(tmp_path):
    """When sink_line > 0, only paths within ±5 lines match."""
    sarif = tmp_path / "ct1.sarif"
    _write_pathproblem_sarif(sarif, [
        {"entry": "A::b", "file": "X.java", "line": 95},   # 5 off — in window
        {"entry": "A::c", "file": "X.java", "line": 100},  # exact match
        {"entry": "A::d", "file": "X.java", "line": 200},  # too far
    ])
    paths = _paths_at_sink_file([sarif], "X.java", 100)
    assert paths == {("A::b", 95), ("A::c", 100)}


def test_pre_only_paths_finds_closed_path(tmp_path):
    """`_pre_only_paths` returns the (entry, sink) tuples that fire
    pre-fix but NOT post-fix. Diff is on the entry — line numbers
    drift between parent_sha and the production tag."""
    pre = tmp_path / "pre.sarif"
    post = tmp_path / "post.sarif"
    _write_pathproblem_sarif(pre, [
        {"entry": "ATMS::startNextMatchingActivity",
         "file": "ActivityTaskManagerService.java", "line": 1100},
        {"entry": "ATMS::startActivity",
         "file": "ActivityTaskManagerService.java", "line": 1100},
    ])
    _write_pathproblem_sarif(post, [
        # startNextMatchingActivity dropped post-fix (gate added).
        # startActivity remains (reached from other entries).
        {"entry": "ATMS::startActivity",
         "file": "ActivityTaskManagerService.java", "line": 1200},
    ])
    pre_set, post_set, pre_only = _pre_only_paths(
        [pre], [post], "ActivityTaskManagerService.java", 0)
    assert ("ATMS::startNextMatchingActivity", 1100) in pre_set
    assert {e for (e, _) in post_set} == {"ATMS::startActivity"}
    assert pre_only == {("ATMS::startNextMatchingActivity", 1100)}


def test_pre_only_paths_empty_when_all_persist(tmp_path):
    """If every pre-fix entry also appears post-fix, pre_only is empty
    — the fix didn't close any entry's ungated chain at sink_file."""
    pre = tmp_path / "pre.sarif"
    post = tmp_path / "post.sarif"
    _write_pathproblem_sarif(pre, [
        {"entry": "A::m", "file": "X.java", "line": 10},
        {"entry": "B::n", "file": "X.java", "line": 11},
    ])
    _write_pathproblem_sarif(post, [
        # Same entries, different lines — counts as same path for diff.
        {"entry": "A::m", "file": "X.java", "line": 20},
        {"entry": "B::n", "file": "X.java", "line": 21},
    ])
    _, _, pre_only = _pre_only_paths([pre], [post], "X.java", 0)
    assert pre_only == set()


def test_paths_at_sink_file_handles_legacy_no_entry_msg(tmp_path):
    """SARIFs from the PR 4.6 (pre-path-problem) CT1 don't carry the
    `from X::Y` tag in their message. Those rows still produce a
    parseable entry — `<unknown-entry>` — so they don't crash the
    diff; but they all collapse onto the same key, which is a
    deliberate degradation: legacy SARIFs lose per-path resolution."""
    sarif = tmp_path / "legacy.sarif"
    sarif.write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"results": [{
            "ruleId": "absp/control-transfer-no-caller-consumption",
            "message": {"text": "CT1: ... no `from` clause here"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "X.java"},
                "region": {"startLine": 10},
            }}],
        }]}]
    }))
    paths = _paths_at_sink_file([sarif], "X.java", 0)
    assert paths == {("<unknown-entry>", 10)}


def test_validate_one_falls_back_to_per_cve_post_build(tmp_path):
    """When the production DB is NOT applicable (other project),
    validate_one rebuilds the post-fix DB as before — two checkouts,
    two builds."""
    cve = CalibrationCVE(
        cve="CVE-6", project="platform/packages/providers/MediaProvider",
        fix_sha="a" * 40, parent_sha="b" * 40,
        sink_file="f.java", sink_line=0,
    )
    workspace = tmp_path / "ws"
    with patch("absp.codeql.validate._checkout_into",
               return_value=True) as ck, \
         patch("absp.codeql.validate._build_db",
               return_value=True) as bd, \
         patch("absp.codeql.validate._run_query_on_db",
               return_value=(0, [tmp_path / "s.sarif"])), \
         patch("absp.codeql.validate.parse_sarif", return_value=[]):
        res = validate_one(cve, "Q1", workspace=workspace)
        assert res.error is None
        assert ck.call_count == 2
        assert bd.call_count == 2
