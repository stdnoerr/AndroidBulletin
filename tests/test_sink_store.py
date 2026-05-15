"""Tests for the sink table — upsert idempotency + JSON mirror schema."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from absp.db import store


@pytest.fixture
def conn(tmp_path):
    db = tmp_path / "test.sqlite"
    return store.connect(db)


def test_upsert_sink_inserts(conn):
    sid = store.upsert_sink(
        conn,
        file="frameworks-base/services/X.java",
        function="doIt",
        lineno=42,
        sink_type="new_File",
        trust_check="assertCallerIsOwnerRootOrVerifier",
        untrusted_params=["name"],
        confidence="high",
        reasoning="caller-supplied name flows into new File(stageDir, name)",
        aosp_tag="android-16.0.0_r4",
        source_sha256="abc123",
    )
    rows = list(conn.execute("SELECT * FROM sink WHERE id = ?", (sid,)).fetchall())
    assert len(rows) == 1
    r = rows[0]
    assert r["function"] == "doIt"
    assert r["sink_type"] == "new_File"
    assert json.loads(r["untrusted_params"]) == ["name"]
    assert r["confidence"] == "high"


def test_upsert_sink_updates_on_same_key(conn):
    """Same (file, function, lineno, sink_type) → in-place update, not duplicate."""
    args = dict(
        file="x.java", function="m", lineno=10, sink_type="new_File",
        aosp_tag="t", source_sha256="s",
    )
    id1 = store.upsert_sink(conn, trust_check="none_found",
                            untrusted_params=[], confidence="low",
                            reasoning="r1", **args)
    id2 = store.upsert_sink(conn, trust_check="enforceCallingPermission",
                            untrusted_params=["x"], confidence="high",
                            reasoning="r2", **args)
    assert id1 == id2
    row = conn.execute("SELECT trust_check, reasoning, untrusted_params FROM sink WHERE id = ?",
                       (id1,)).fetchone()
    assert row["trust_check"] == "enforceCallingPermission"
    assert row["reasoning"] == "r2"
    assert json.loads(row["untrusted_params"]) == ["x"]
    # And only one row in total.
    assert conn.execute("SELECT COUNT(*) FROM sink").fetchone()[0] == 1


def test_upsert_sink_rejects_bad_enum(conn):
    with pytest.raises(ValueError, match="sink_type"):
        store.upsert_sink(conn, file="x", function="m", lineno=1,
                          sink_type="garbage", trust_check="none_found",
                          untrusted_params=[], confidence="low",
                          reasoning="", aosp_tag=None, source_sha256=None)
    with pytest.raises(ValueError, match="trust_check"):
        store.upsert_sink(conn, file="x", function="m", lineno=1,
                          sink_type="new_File", trust_check="garbage",
                          untrusted_params=[], confidence="low",
                          reasoning="", aosp_tag=None, source_sha256=None)
    with pytest.raises(ValueError, match="confidence"):
        store.upsert_sink(conn, file="x", function="m", lineno=1,
                          sink_type="new_File", trust_check="none_found",
                          untrusted_params=[], confidence="moderate",
                          reasoning="", aosp_tag=None, source_sha256=None)


def test_delete_sinks_for_file_scopes_correctly(conn):
    store.upsert_sink(conn, file="A.java", function="m", lineno=1,
                      sink_type="new_File", trust_check="none_found",
                      untrusted_params=[], confidence="low",
                      reasoning="", aosp_tag=None, source_sha256=None)
    store.upsert_sink(conn, file="B.java", function="m", lineno=1,
                      sink_type="new_File", trust_check="none_found",
                      untrusted_params=[], confidence="low",
                      reasoning="", aosp_tag=None, source_sha256=None)
    n = store.delete_sinks_for_file(conn, "A.java")
    assert n == 1
    assert conn.execute("SELECT COUNT(*) FROM sink").fetchone()[0] == 1
    assert conn.execute("SELECT file FROM sink").fetchone()["file"] == "B.java"


def test_write_sinks_json_round_trips(conn, tmp_path):
    from absp.sinks import sweep as sw
    store.upsert_sink(conn, file="x.java", function="m", lineno=7,
                      sink_type="parcel_fd_open", trust_check="checkCallingUriPermission",
                      untrusted_params=["uri"], confidence="medium",
                      reasoning="UriPermission grant required",
                      aosp_tag="android-16.0.0_r4", source_sha256="ff")
    out = tmp_path / "sinks.json"
    sw.write_sinks_json(conn, out)
    data = json.loads(out.read_text())
    assert data["schema_version"] == 1
    assert "generated_at" in data
    assert len(data["sinks"]) == 1
    s = data["sinks"][0]
    assert s["file"] == "x.java"
    assert s["sink_type"] == "parcel_fd_open"
    assert s["untrusted_params"] == ["uri"]
    assert s["aosp_tag"] == "android-16.0.0_r4"
