"""Parser for MediaTek Product Security Bulletin pages.

URL pattern: ``https://corp.mediatek.com/product-security-bulletin/<Month-YYYY>``
(e.g. ``April-2025``).

Page structure:
- A summary table mapping Severity → CVE list (rarely needed once details exist).
- One detail table per CVE, with key/value rows: CVE, Title, Severity,
  Vulnerability Type, CWE, Description, Affected Chipsets, Affected Software
  Versions, Report Source.

Emits one ``VendorAdvisory`` per CVE detail table.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Iterator

from bs4 import BeautifulSoup, Tag

log = logging.getLogger(__name__)

_KEYS_OF_INTEREST = {
    "CVE": "cve_id",
    "Title": "title",
    "Severity": "severity",
    "Vulnerability Type": "type",
    "CWE": "cwe",
    "Description": "description",
    "Affected Chipsets": "affected_chipsets",
    "Affected Software Versions": "affected_software",
    "Report Source": "report_source",
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass(slots=True)
class VendorAdvisory:
    cve_id: str | None
    vendor: str = "mediatek"
    vendor_advisory_id: str | None = None  # MediaTek uses CVE as primary key
    severity: str | None = None
    technology_area: str | None = None      # mapped from sub-component when sensible
    description: str | None = None
    affected_versions: list[str] = field(default_factory=list)  # chipsets + SW versions
    fixed_version: str | None = None        # MediaTek doesn't publish; left None
    title: str | None = None
    cwe: str | None = None
    type: str | None = None
    raw: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ParsedVendorBulletin:
    vendor: str
    month: str          # 'YYYY-MM-01'
    advisories: list[VendorAdvisory] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)


def parse_bulletin(html: bytes | str, *, month: str) -> ParsedVendorBulletin:
    soup = BeautifulSoup(html, "lxml")
    tables = soup.find_all("table")
    bulletin = ParsedVendorBulletin(vendor="mediatek", month=month)

    for tbl in tables:
        adv = _parse_detail_table(tbl)
        if adv is not None:
            bulletin.advisories.append(adv)

    if not bulletin.advisories:
        bulletin.parser_warnings.append("no per-CVE detail tables matched")
    return bulletin


def _parse_detail_table(table: Tag) -> VendorAdvisory | None:
    """A MediaTek per-CVE detail table is one with a 'CVE' header row whose
    second column is a CVE identifier."""
    rows = table.find_all("tr")
    if not rows:
        return None
    kv: dict[str, str] = {}
    for r in rows:
        cells = r.find_all(["th", "td"])
        if len(cells) < 2:
            continue
        key = cells[0].get_text(" ", strip=True)
        val = cells[1].get_text(" ", strip=True)
        kv[key] = val

    cve = kv.get("CVE", "").strip()
    if not _CVE_RE.match(cve):
        return None

    affected: list[str] = []
    chipsets = kv.get("Affected Chipsets") or ""
    if chipsets:
        affected.extend([c.strip() for c in re.split(r"[,;]", chipsets) if c.strip()])
    software = kv.get("Affected Software Versions") or ""
    if software:
        # Software often has multi-line / phrase format; keep as one entry.
        affected.append(f"sw: {software}")

    return VendorAdvisory(
        cve_id=cve,
        severity=kv.get("Severity") or None,
        title=kv.get("Title") or None,
        type=kv.get("Vulnerability Type") or None,
        cwe=kv.get("CWE") or None,
        description=kv.get("Description") or None,
        affected_versions=affected,
        technology_area=_derive_technology_area(kv.get("Title")),
        raw=kv,
    )


def _derive_technology_area(title: str | None) -> str | None:
    if not title:
        return None
    # MediaTek titles read like "Out-of-bounds write in wlan" / "... in keymaster".
    m = re.search(r"in\s+([A-Za-z0-9_./ -]+?)\s*$", title)
    if m:
        return m.group(1).strip()
    return None
