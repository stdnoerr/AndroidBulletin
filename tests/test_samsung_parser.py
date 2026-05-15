"""Snapshot regression tests for the Samsung SMR parser.

Pinned against ``tests/fixtures/samsung/<YYYY-MM-01>.html``. SMR pages have a
flat per-CVE table — counts shift month-to-month with the bulletin contents.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from absp.ingest.samsung_parser import parse_bulletin

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"

EXPECTED: dict[str, dict] = {
    "2025-04-01": {"advisories": 642, "min_critical": 30, "min_high": 400},
}


@pytest.mark.parametrize("month", sorted(EXPECTED))
def test_parse_fixture(month: str) -> None:
    body = (FIXTURES / f"{month}.html").read_bytes()
    bulletin = parse_bulletin(body, month=month)

    exp = EXPECTED[month]
    assert len(bulletin.advisories) == exp["advisories"]
    assert bulletin.parser_warnings == [], bulletin.parser_warnings
    assert bulletin.vendor == "samsung"

    sev = Counter(a.severity for a in bulletin.advisories)
    assert sev["Critical"] >= exp["min_critical"]
    assert sev["High"] >= exp["min_high"]


def test_advisory_shape() -> None:
    """Every advisory has cve_id matching the canonical pattern (when present)
    and an SMR-style vendor_advisory_id when one is published."""
    body = (FIXTURES / "2025-04-01.html").read_bytes()
    bulletin = parse_bulletin(body, month="2025-04-01")
    n_with_smr = 0
    for a in bulletin.advisories:
        if a.cve_id is not None:
            assert a.cve_id.startswith("CVE-"), a.cve_id
        if a.vendor_advisory_id and a.vendor_advisory_id.startswith("SMR-"):
            n_with_smr += 1
    # SMR-* IDs aren't required on every row, but at least *some* rows should
    # carry them — otherwise the parser is missing the SMR column entirely.
    assert n_with_smr >= 50, f"only {n_with_smr} rows have SMR-* IDs"
