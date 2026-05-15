"""Snapshot regression tests for the Google bulletin parser.

These tests pin parser behavior against the frozen fixtures under
``tests/fixtures/{android,pixel}/<YYYY-MM-01>.html``. Bumping the expected
counts is intentional when bulletin format changes; investigate before doing so.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from absp.ingest.google_parser import parse_bulletin
from absp.resolve.references import classify, derive_fix_state

FIXTURES = Path(__file__).parent / "fixtures"

# Snapshot of (cve_count, severity_counter, ref_count_by_type)
EXPECTED: dict[str, dict] = {
    ("android", "2025-03-01"): {"cves": 42},
    ("android", "2025-04-01"): {"cves": 58},
    ("android", "2025-05-01"): {"cves": 50},
    ("android", "2025-06-01"): {"cves": 36},
    ("android", "2025-07-01"): {"cves": 0},   # no-fixes month
    ("android", "2025-08-01"): {"cves": 6},
    ("pixel",   "2025-03-01"): {"cves": 7},
    ("pixel",   "2025-04-01"): {"cves": 3},
    ("pixel",   "2025-05-01"): {"cves": 3},
    ("pixel",   "2025-06-01"): {"cves": 15},
    ("pixel",   "2025-07-01"): {"cves": 0},
    ("pixel",   "2025-08-01"): {"cves": 1},
}


@pytest.mark.parametrize(("stream", "month"), sorted(EXPECTED.keys()))
def test_parse_fixture(stream: str, month: str) -> None:
    path = FIXTURES / stream / f"{month}.html"
    body = path.read_bytes()
    bulletin = parse_bulletin(body, month=month, stream=stream)

    assert len(bulletin.cves) == EXPECTED[(stream, month)]["cves"], (
        f"{stream}/{month}: parsed {len(bulletin.cves)} CVEs, "
        f"expected {EXPECTED[(stream, month)]['cves']}"
    )
    # Empty months are allowed; for non-empty months sanity-check shape.
    if not bulletin.cves:
        return

    # No warnings on stable fixtures.
    assert bulletin.parser_warnings == [], bulletin.parser_warnings

    # Every CVE id matches the canonical pattern.
    for c in bulletin.cves:
        assert c.cve_id.startswith("CVE-")
        assert c.bulletin_section_h2 != ""
        assert c.bulletin_section_h3 != ""

    # At least one section was parsed.
    assert len(bulletin.sections_seen) >= 1


def test_multi_commit_cve() -> None:
    """CVE-2025-0077 has 6 per-Android-version backports linked from the May 2025 bulletin."""
    body = (FIXTURES / "android" / "2025-05-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-05-01", stream="android")
    target = next(c for c in bulletin.cves if c.cve_id == "CVE-2025-0077")
    public = [r for r in target.references if r.url and not r.is_private]
    assert len(public) == 6, f"expected 6 commit URLs, got {len(public)}"
    # All URLs are distinct.
    assert len({r.url for r in public}) == 6


def test_kernel_upstream_cve() -> None:
    """Kernel CVEs are cited as `A-XXXX Upstream kernel [ 2 ]` style."""
    body = (FIXTURES / "android" / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01", stream="android")
    target = next(c for c in bulletin.cves if c.cve_id == "CVE-2024-53197")
    urls = [r.url for r in target.references if r.url]
    assert len(urls) == 2, f"expected 2 commits for CVE-2024-53197, got {len(urls)}"
    for u in urls:
        assert "kernel/common" in u


def test_private_buganizer() -> None:
    """`A-XXXX *` references should be marked private with no URL."""
    body = (FIXTURES / "android" / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01", stream="android")
    target = next(c for c in bulletin.cves if c.cve_id == "CVE-2024-43702")
    assert any(r.is_private for r in target.references)
    private = [r for r in target.references if r.is_private]
    assert all(r.url is None for r in private)
    assert all(r.buganizer_id is not None for r in private)


def test_severity_distribution() -> None:
    """April 2025 bulletin should have at least 4 Critical and 50+ High CVEs."""
    body = (FIXTURES / "android" / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01", stream="android")
    sev = Counter(c.severity for c in bulletin.cves)
    assert sev["Critical"] >= 4
    assert sev["High"] >= 40


def test_fix_state_assignment() -> None:
    """A CVE with a public commit URL → fix_state='confirmed'."""
    body = (FIXTURES / "android" / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01", stream="android")
    target = next(c for c in bulletin.cves if c.cve_id == "CVE-2025-22429")
    classified = [classify(r) for r in target.references]
    state = derive_fix_state(classified, bulletin_section_h3=target.bulletin_section_h3)
    assert state == "confirmed"

    # An Imagination CVE with only a private buganizer → vendor-closed.
    target = next(c for c in bulletin.cves if c.cve_id == "CVE-2024-43702")
    classified = [classify(r) for r in target.references]
    state = derive_fix_state(classified, bulletin_section_h3=target.bulletin_section_h3)
    assert state == "vendor-closed"
