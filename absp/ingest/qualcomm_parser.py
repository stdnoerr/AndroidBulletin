"""Parser for Qualcomm Product Security Bulletin pages.

URL pattern: ``https://docs.qualcomm.com/product/publicresources/securitybulletin/<month>-<year>-bulletin.html``

The page is JS-rendered (React) — a static httpx fetch returns no CVE data.
Use ``absp.ingest.playwright_fetch.fetch_rendered`` to obtain the post-hydration
HTML, then this parser handles the structured tables.

Structure (after render):
- Summary tables with columns: ``Public ID | Security Rating | CVSS Rating |
  Technology Area | Date Reported``
- Per-CVE detail tables (13 rows of key/value): CVE ID, Title, Description,
  Type, CVSS Score, CVSS Vector, CWE, etc.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from bs4 import BeautifulSoup, Tag

from absp.ingest.mediatek_parser import ParsedVendorBulletin, VendorAdvisory

log = logging.getLogger(__name__)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def parse_bulletin(html: bytes | str, *, month: str) -> ParsedVendorBulletin:
    soup = BeautifulSoup(html, "lxml")
    advisories: dict[str, VendorAdvisory] = {}  # CVE → advisory (for merge)
    warnings: list[str] = []

    for tbl in soup.find_all("table"):
        # Detail tables: first row is "CVE ID | <CVE-XXXX-NNNNN>"
        rows = tbl.find_all("tr")
        if not rows:
            continue
        first_cells = [c.get_text(" ", strip=True) for c in rows[0].find_all(["th", "td"])]
        if len(first_cells) >= 2 and first_cells[0] in ("CVE ID", "Public ID") \
           and _CVE_RE.match(first_cells[1] or ""):
            adv = _parse_detail_table(rows)
            if adv is not None:
                # Merge or set
                if adv.cve_id in advisories:
                    _merge_advisory(advisories[adv.cve_id], adv)
                else:
                    advisories[adv.cve_id] = adv
            continue

        # Summary tables: header is ['Public ID', 'Security Rating', 'CVSS Rating',
        # 'Technology Area', 'Date Reported']
        if first_cells == ["Public ID", "Security Rating", "CVSS Rating",
                           "Technology Area", "Date Reported"]:
            for r in rows[1:]:
                cells = [c.get_text(" ", strip=True) for c in r.find_all(["th", "td"])]
                if len(cells) < 5:
                    continue
                cve, sev, cvss, area, _date = cells[:5]
                if not _CVE_RE.match(cve):
                    continue
                if cve not in advisories:
                    advisories[cve] = VendorAdvisory(
                        cve_id=cve, vendor="qualcomm",
                        vendor_advisory_id=None,
                        severity=sev or None,
                        technology_area=area or None,
                    )
                else:
                    a = advisories[cve]
                    a.severity = a.severity or (sev or None)
                    a.technology_area = a.technology_area or (area or None)

    if not advisories:
        warnings.append("no advisories parsed (page may not have hydrated)")
    return ParsedVendorBulletin(
        vendor="qualcomm", month=month,
        advisories=list(advisories.values()),
        parser_warnings=warnings,
    )


def _parse_detail_table(rows: list[Tag]) -> VendorAdvisory | None:
    kv: dict[str, str] = {}
    for r in rows:
        cells = r.find_all(["th", "td"])
        if len(cells) < 2:
            continue
        k = cells[0].get_text(" ", strip=True)
        v = cells[1].get_text(" ", strip=True)
        kv[k] = v
    cve = kv.get("CVE ID") or kv.get("Public ID") or ""
    if not _CVE_RE.match(cve):
        return None
    return VendorAdvisory(
        cve_id=cve, vendor="qualcomm",
        vendor_advisory_id=None,
        severity=kv.get("Security Rating") or None,
        technology_area=kv.get("Technology Area") or None,
        description=kv.get("Description") or None,
        title=kv.get("Title") or None,
        cwe=kv.get("CWE") or None,
        type=kv.get("Vulnerability Type") or kv.get("Type") or None,
        raw=kv,
    )


def _merge_advisory(existing: VendorAdvisory, new: VendorAdvisory) -> None:
    """Fold new info into existing record (summary + detail can both contribute)."""
    existing.severity = existing.severity or new.severity
    existing.technology_area = existing.technology_area or new.technology_area
    existing.description = existing.description or new.description
    existing.title = existing.title or new.title
    existing.cwe = existing.cwe or new.cwe
    existing.type = existing.type or new.type
    if new.raw:
        existing.raw.update(new.raw)
