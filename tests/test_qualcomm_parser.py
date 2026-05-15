"""Snapshot regression tests for the Qualcomm bulletin parser.

Qualcomm's docs.qualcomm.com pages are React SPAs — fixtures must be the
*post-hydration* HTML captured via Playwright (see
``absp.ingest.playwright_fetch``). Static HTML from httpx will return zero
advisories.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from absp.ingest.qualcomm_parser import parse_bulletin

FIXTURES = Path(__file__).parent / "fixtures" / "qualcomm"

EXPECTED: dict[str, dict] = {
    "2025-04-01": {"advisories": 34, "min_critical": 4, "min_high": 20},
}


@pytest.mark.parametrize("month", sorted(EXPECTED))
def test_parse_fixture(month: str) -> None:
    body = (FIXTURES / f"{month}.html").read_bytes()
    bulletin = parse_bulletin(body, month=month)

    exp = EXPECTED[month]
    assert len(bulletin.advisories) == exp["advisories"]
    assert bulletin.parser_warnings == [], bulletin.parser_warnings
    assert bulletin.vendor == "qualcomm"

    sev = Counter(a.severity for a in bulletin.advisories)
    assert sev["Critical"] >= exp["min_critical"]
    assert sev["High"] >= exp["min_high"]


def test_summary_and_detail_merge() -> None:
    """Each advisory is the merged result of summary-table row + detail-table
    key/values. Non-trivial fields (technology_area, title) should be
    populated from the detail table on most CVEs."""
    body = (FIXTURES / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01")
    with_area = sum(1 for a in bulletin.advisories if a.technology_area)
    with_title = sum(1 for a in bulletin.advisories if a.title)
    # On any healthy month nearly every CVE carries both fields.
    assert with_area >= 0.9 * len(bulletin.advisories), \
        f"only {with_area}/{len(bulletin.advisories)} have technology_area"
    assert with_title >= 0.9 * len(bulletin.advisories), \
        f"only {with_title}/{len(bulletin.advisories)} have title"


def test_cve_id_uniqueness() -> None:
    body = (FIXTURES / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01")
    ids = [a.cve_id for a in bulletin.advisories]
    assert len(ids) == len(set(ids)), "duplicate CVE IDs in advisory list"
    for cid in ids:
        assert cid.startswith("CVE-"), cid


def test_no_advisories_on_unhydrated_html() -> None:
    """If someone feeds the parser a static (un-rendered) Qualcomm page, it
    should return zero advisories with a hydration warning rather than
    raising or quietly succeeding."""
    body = b"<html><body><h1>Empty</h1></body></html>"
    bulletin = parse_bulletin(body, month="2025-04-01")
    assert bulletin.advisories == []
    assert any("hydrat" in w for w in bulletin.parser_warnings)
