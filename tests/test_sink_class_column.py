"""Tests for the `sink_class` column added in PR4.5.

Backward compat:
  - Existing rows backfill to 'file_uri' via the column DEFAULT.
  - `store.upsert_sink` without `sink_class` parameter still works
    (defaults to 'file_uri').
  - `store.upsert_sink` with a new class writes the new value.
  - Invalid sink_class raises ValueError.
"""
from __future__ import annotations

import pytest

from absp.db import store


@pytest.fixture
def conn(tmp_path):
    db = tmp_path / "test.sqlite"
    return store.connect(db)


def test_sink_table_has_sink_class_column(conn):
    cols = {row[1] for row in conn.execute("PRAGMA table_info(sink)").fetchall()}
    assert "sink_class" in cols


def test_default_sink_class_is_file_uri(conn):
    """An old-style upsert_sink call (no sink_class kwarg) lands in the
    file_uri catalog. Existing PR3 callers don't need to change."""
    sid = store.upsert_sink(
        conn,
        file="x.java", function="m", lineno=10,
        sink_type="new_File", trust_check="none_found",
        untrusted_params=[], confidence="low",
        reasoning="", aosp_tag=None, source_sha256=None,
    )
    row = conn.execute("SELECT sink_class FROM sink WHERE id = ?", (sid,)).fetchone()
    assert row["sink_class"] == "file_uri"


def test_state_mutation_sink_class_writes_correctly(conn):
    sid = store.upsert_sink(
        conn,
        file="y.java", function="m2", lineno=20,
        sink_type="appops_set_mode", trust_check="checkPermission_3arg",
        untrusted_params=["pkg"], confidence="high",
        reasoning="checkPermission(perm, pid, uid) found",
        aosp_tag="android-16.0.0_r4", source_sha256="abc",
        sink_class="state_mutation",
    )
    row = conn.execute(
        "SELECT sink_class, sink_type FROM sink WHERE id = ?", (sid,)
    ).fetchone()
    assert row["sink_class"] == "state_mutation"
    assert row["sink_type"] == "appops_set_mode"


def test_invalid_sink_class_rejected(conn):
    with pytest.raises(ValueError, match="sink_class"):
        store.upsert_sink(
            conn,
            file="x.java", function="m", lineno=1,
            sink_type="new_File", trust_check="none_found",
            untrusted_params=[], confidence="low",
            reasoning="", aosp_tag=None, source_sha256=None,
            sink_class="garbage_class",
        )


def test_iter_sinks_by_class_filters(conn):
    store.upsert_sink(
        conn, file="a.java", function="m", lineno=1,
        sink_type="new_File", trust_check="none_found",
        untrusted_params=[], confidence="low", reasoning="",
        aosp_tag=None, source_sha256=None,
        sink_class="file_uri",
    )
    store.upsert_sink(
        conn, file="b.java", function="m", lineno=2,
        sink_type="appops_set_mode", trust_check="none_found",
        untrusted_params=[], confidence="low", reasoning="",
        aosp_tag=None, source_sha256=None,
        sink_class="state_mutation",
    )
    file_uri = store.iter_sinks_by_class(conn, "file_uri")
    state_mut = store.iter_sinks_by_class(conn, "state_mutation")
    assert len(file_uri) == 1 and file_uri[0]["file"] == "a.java"
    assert len(state_mut) == 1 and state_mut[0]["file"] == "b.java"


def test_legacy_rows_present_in_real_db():
    """If data/absp.sqlite exists with prior PR3 rows, those rows must
    have sink_class='file_uri' from the migration backfill."""
    from pathlib import Path
    real = Path("data/absp.sqlite")
    if not real.exists():
        pytest.skip("no real DB to migrate-check against")
    conn = store.connect(real)
    legacy = conn.execute(
        "SELECT COUNT(*) FROM sink WHERE sink_class IS NULL OR sink_class = ''"
    ).fetchone()[0]
    assert legacy == 0, "migration left rows without sink_class"


def test_sink_classes_constant_includes_pr4_5():
    assert "file_uri" in store.SINK_CLASSES
    assert "state_mutation" in store.SINK_CLASSES


def test_state_mutation_trust_checks_present():
    """The trust_check enum must include the PR4.5 additions so
    sweep.py can record classifier verdicts without ValueError."""
    expected = {
        "enforceCallingPermission_provider_3arg",
        "checkPermission_3arg",
        "checkGrantUriPermission",
        "enforceCallingPackage",
        "enforceNotIsolatedCaller",
    }
    assert expected.issubset(set(store.TRUST_CHECKS))
