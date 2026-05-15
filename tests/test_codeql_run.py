"""Tests for absp.codeql.run — SARIF parse + candidate upsert.

We don't run actual CodeQL here (would need a built DB). Instead we
construct a synthetic SARIF document with one Q1-style result and verify:
  - parse_sarif extracts the correct (file, line) triple
  - upsert_findings writes to the candidate table with query_id=Q1 and
    state='triage-needed'
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from absp.codeql.run import parse_sarif, upsert_findings, SarifFinding
from absp.db import store


@pytest.fixture
def conn(tmp_path):
    db = tmp_path / "test.sqlite"
    return store.connect(db)


def _write_sarif(path: Path, *, rule_id: str, file: str, line: int,
                 message: str = "test finding") -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL"}},
                "results": [
                    {
                        "ruleId": rule_id,
                        "message": {"text": message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": file},
                                    "region": {"startLine": line, "endLine": line},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    path.write_text(json.dumps(sarif))


def test_parse_sarif_extracts_one_finding(tmp_path):
    sarif = tmp_path / "Q1.sarif"
    _write_sarif(sarif,
                 rule_id="absp/path-injection-new-file",
                 file="frameworks-base/services/X.java",
                 line=1904,
                 message="Q1: caller-supplied name flows ...")
    findings = parse_sarif(sarif, query_id="Q1")
    assert len(findings) == 1
    f = findings[0]
    assert f.query_id == "Q1"
    assert f.rule_id == "absp/path-injection-new-file"
    assert f.file == "frameworks-base/services/X.java"
    assert f.line == 1904
    assert "caller-supplied" in f.message


def test_parse_sarif_strips_file_uri_prefix(tmp_path):
    sarif = tmp_path / "Q1.sarif"
    _write_sarif(sarif, rule_id="absp/x", file="file://foo/bar.java", line=10)
    findings = parse_sarif(sarif, "Q1")
    assert findings[0].file == "foo/bar.java"


def test_parse_sarif_skips_results_without_location(tmp_path):
    sarif = tmp_path / "Q1.sarif"
    bad = {
        "version": "2.1.0",
        "runs": [{
            "results": [
                {"ruleId": "r", "message": {"text": "noloc"}, "locations": []},
                {"ruleId": "r", "message": {"text": "no-region"},
                 "locations": [{"physicalLocation":
                                {"artifactLocation": {"uri": "x.java"}}}]},
            ]
        }],
    }
    sarif.write_text(json.dumps(bad))
    assert parse_sarif(sarif, "Q1") == []


def test_upsert_findings_writes_candidate_with_q1_query_id(conn):
    findings = [
        SarifFinding(
            query_id="Q1",
            rule_id="absp/path-injection-new-file",
            file="frameworks-base/services/X.java",
            line=1904,
            end_line=1904,
            message="Q1: caller-supplied name flows ...",
        )
    ]
    n = upsert_findings(findings, conn)
    assert n == 1
    rows = conn.execute(
        "SELECT query_id, file_path, line, state, source, message FROM candidate"
    ).fetchall()
    assert len(rows) == 1
    r = rows[0]
    assert r["query_id"] == "Q1"
    assert r["file_path"] == "frameworks-base/services/X.java"
    assert r["line"] == 1904
    assert r["state"] == "triage-needed"
    assert r["source"] == "codeql"


def test_upsert_findings_is_idempotent(conn):
    """Re-running the same query shouldn't duplicate rows — upsert keys on
    (query_id, file_path, line)."""
    f = SarifFinding(query_id="Q1", rule_id="r", file="x.java",
                     line=10, end_line=10, message="m")
    upsert_findings([f], conn)
    upsert_findings([f], conn)
    assert conn.execute("SELECT COUNT(*) FROM candidate").fetchone()[0] == 1
