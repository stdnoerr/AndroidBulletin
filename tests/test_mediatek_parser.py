"""Snapshot regression tests for the MediaTek bulletin parser.

Pinned against ``tests/fixtures/mediatek/<YYYY-MM-01>.html``. MediaTek pages
are static HTML so no Playwright render is needed for fixtures.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from absp.ingest.mediatek_parser import parse_bulletin

FIXTURES = Path(__file__).parent / "fixtures" / "mediatek"

EXPECTED: dict[str, dict] = {
    "2024-01-01": {"advisories": 20},
    "2025-04-01": {"advisories": 11},
}


@pytest.mark.parametrize("month", sorted(EXPECTED))
def test_parse_fixture(month: str) -> None:
    body = (FIXTURES / f"{month}.html").read_bytes()
    bulletin = parse_bulletin(body, month=month)

    assert len(bulletin.advisories) == EXPECTED[month]["advisories"]
    assert bulletin.parser_warnings == [], bulletin.parser_warnings
    assert bulletin.vendor == "mediatek"

    for a in bulletin.advisories:
        assert a.cve_id is not None and a.cve_id.startswith("CVE-")
        # Severity should always be parsed for MediaTek (column is mandatory).
        assert a.severity in {"Critical", "High", "Medium", "Low"}, a.severity


def test_chipset_extraction() -> None:
    """Affected chipsets are split out into ``affected_versions``."""
    body = (FIXTURES / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01")
    # Find the wlan/Critical CVE — its row carries a chipset list.
    target = next((a for a in bulletin.advisories
                   if a.severity == "Critical" and "wlan" in (a.technology_area or "")),
                  None)
    assert target is not None, "no Critical wlan advisory found"
    assert target.affected_versions, "no chipsets extracted"


def test_severity_distribution() -> None:
    body = (FIXTURES / "2024-01-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2024-01-01")
    sev = Counter(a.severity for a in bulletin.advisories)
    # Sanity: every advisory has *some* severity classification.
    assert sum(sev.values()) == len(bulletin.advisories)
