"""Tests for absp.dedup.lookup.

Two required acceptance tests:
    - F1 site (PackageInstallerSession.requestChecksums) returns empty:
      Although other CVEs touch that file, none of them touch the
      `requestChecksums` function, so the function-strict matcher must
      filter them out.
    - A known existing path-traversal CVE on a different file returns the
      CVE when looked up by its function.

We use the production DB (data/absp.sqlite) so we exercise the live
cve_file_class view + the production cached patches. The tests are
read-only.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from absp.db import store
from absp.dedup import CVEMatch, lookup, normalize_path


@pytest.fixture(scope="module")
def conn():
    """Open the project DB read-only. Skip the suite if the DB hasn't been
    populated by `absp ingest` yet."""
    db = Path("data/absp.sqlite")
    if not db.exists():
        pytest.skip("data/absp.sqlite not present; run `absp ingest` first")
    c = store.connect(db)
    n = c.execute("SELECT COUNT(*) FROM fix_commit").fetchone()[0]
    if n == 0:
        pytest.skip("fix_commit table is empty")
    yield c
    c.close()


def test_normalize_path_strips_prefixes():
    assert normalize_path("platform/frameworks/base/Foo.java") == "frameworks/base/Foo.java"
    assert normalize_path("aosp/Foo.java") == "Foo.java"
    assert normalize_path("/platform/aosp/foo") == "foo"
    assert normalize_path("foo") == "foo"
    assert normalize_path("") == ""


def test_f1_site_returns_empty(conn):
    """F1 site: PackageInstallerSession.java/requestChecksums — none of the
    CVEs that touch this file actually touch the `requestChecksums` method,
    so the dedup result must be empty.

    Sanity check: the FILE is touched by multiple CVEs (CVE-2023-21081 and
    CVE-2023-21099 both edit BG-FGS/BAL-bypass code), so the empty result
    confirms function-level discrimination is working — not just file
    matching.
    """
    file_path = "services/core/java/com/android/server/pm/PackageInstallerSession.java"
    function_name = "requestChecksums"

    # Sanity: confirm the file IS in cve_file_class so we're testing real
    # discrimination, not absence of data.
    file_cves = conn.execute(
        "SELECT DISTINCT cve_id FROM cve_file_class WHERE file_path = ?",
        (file_path,),
    ).fetchall()
    assert len(file_cves) > 0, (
        f"test precondition failed: no CVEs touch {file_path} at all — "
        "data state changed, update the fixture"
    )

    result = lookup(file_path, function_name, conn=conn)
    assert result == [], (
        f"expected empty for requestChecksums on PackageInstallerSession.java, "
        f"got {len(result)} matches: {result!r}"
    )


def test_known_path_traversal_returns_cve(conn):
    """A known path-traversal CVE in MmsProvider.java touches the `update`
    method; `lookup` with that file+function must surface it.

    CVE-2025-48609 is the chosen reference (vuln_type=input-validation,
    trigger_surface=file-format, subject mentions "Preventing deleting file
    that does not belong to parts directory"). It's a path-traversal-class
    CVE in our corpus.
    """
    file_path = "src/com/android/providers/telephony/MmsProvider.java"
    function_name = "update"

    result = lookup(file_path, function_name, conn=conn)
    cve_ids = {m.cve_id for m in result}
    assert "CVE-2025-48609" in cve_ids, (
        f"expected CVE-2025-48609 in matches for {file_path}#{function_name}; "
        f"got {sorted(cve_ids)}"
    )
    # Each match is a CVEMatch with the right shape.
    for m in result:
        assert isinstance(m, CVEMatch)
        assert m.cve_id.startswith("CVE-")
        assert len(m.fix_commit_sha) == 40
        assert m.fix_aosp_tag is None or m.fix_aosp_tag.startswith("android-security-")


def test_vuln_type_filter_narrows_results(conn):
    """The optional `vuln_type` filter must drop matches whose classifier
    label disagrees."""
    file_path = "src/com/android/providers/telephony/MmsProvider.java"

    all_results = lookup(file_path, "update", conn=conn)
    if not all_results:
        pytest.skip("no matches on MmsProvider.update to filter")

    # Pick the type of the first match and re-filter; result must contain it.
    target_type = all_results[0].vuln_type
    if target_type is None:
        pytest.skip("first match lacks vuln_type classification")
    filtered = lookup(file_path, "update", vuln_type=target_type, conn=conn)
    assert len(filtered) > 0
    for m in filtered:
        assert (m.vuln_type or "").lower() == target_type.lower()

    # And an obviously-wrong vuln_type must drop everything to zero.
    bogus = lookup(file_path, "update", vuln_type="this-vuln-type-does-not-exist", conn=conn)
    assert bogus == []
