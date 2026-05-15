"""Parser for Samsung Mobile Security Maintenance Release (SMR) bulletins.

URL pattern: ``https://security.samsungmobile.com/securityUpdate.smsb`` (one
page lists all months); each month is rendered as an accordion ``wrap_acc``
div containing:
- ``acc_title`` with the SMR identifier (e.g. ``SMR-DEC-2025``)
- ``acc_sub`` with the body: per-severity CVE lists for Google patches AND
  Samsung's own SVE-* / SMR Patches sections.

Emits one ``VendorAdvisory`` per CVE (or per SVE) per month, tagged with the
SMR ID the CVE was published under.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Iterator

from bs4 import BeautifulSoup, Tag

from absp.ingest.mediatek_parser import VendorAdvisory, ParsedVendorBulletin

log = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_SVE_RE = re.compile(r"SVE-\d{4}-\d{4,7}")
_SMR_RE = re.compile(r"SMR-([A-Z]{3})-(\d{4})")
_MONTH_FROM_SMR = {
    "JAN": "01", "FEB": "02", "MAR": "03", "APR": "04", "MAY": "05", "JUN": "06",
    "JUL": "07", "AUG": "08", "SEP": "09", "OCT": "10", "NOV": "11", "DEC": "12",
}


def parse_bulletin(html: bytes | str, *, month: str | None = None) -> ParsedVendorBulletin:
    """Parse the Samsung SMR index page.

    The page contains every month historically; we emit advisories for every
    month detected. The optional ``month`` argument is the *requested* month
    in ``YYYY-MM-01`` form; only used as a default if no SMR-month detected.
    """
    soup = BeautifulSoup(html, "lxml")
    advisories: list[VendorAdvisory] = []
    warnings: list[str] = []

    # Each `wrap_acc` div is one SMR month.
    for wrap in soup.find_all("div", class_="wrap_acc"):
        title_div = wrap.find("div", class_="acc_title")
        sub_div = wrap.find("div", class_="acc_sub")
        if title_div is None or sub_div is None:
            continue
        title_text = title_div.get_text(" ", strip=True)
        m = _SMR_RE.search(title_text)
        if not m:
            warnings.append(f"unrecognized SMR title: {title_text[:50]}")
            continue
        smr_month = _MONTH_FROM_SMR.get(m.group(1).upper())
        smr_year = m.group(2)
        if not smr_month:
            warnings.append(f"unknown month abbreviation: {m.group(1)}")
            continue
        smr_id = f"SMR-{smr_year}-{smr_month}"
        bulletin_month = f"{smr_year}-{smr_month}-01"
        advisories.extend(_parse_month_section(sub_div, smr_id=smr_id, bulletin_month=bulletin_month))

    return ParsedVendorBulletin(
        vendor="samsung",
        month=month or "",
        advisories=advisories,
        parser_warnings=warnings,
    )


_SVE_PAIR_RE = re.compile(r"(SVE-\d{4}-\d{4,7})(?:\s*\(\s*(CVE-\d{4}-\d{4,7})\s*\))?")
_SEV_LINE_RE = re.compile(r"^Severity:\s*(\w+)", re.IGNORECASE)
_AFFECTED_LINE_RE = re.compile(r"^Affected versions:\s*(.+)", re.IGNORECASE)


def _parse_month_section(sub_div: Tag, *, smr_id: str, bulletin_month: str) -> list[VendorAdvisory]:
    """Walk the body of one SMR month accordion.

    Two structured regions:

    1. **Google Patches** — severity headers (Critical/High/Moderate) followed
       by comma-separated CVE lists (``CVE-2025-XXXX, CVE-2025-YYYY, ...``).
       One advisory per CVE, severity inherited from header.

    2. **Samsung Vulnerabilities (SVE)** — lines like
       ``SVE-2024-1840(CVE-2025-21072): Out-of-bounds write in decoding metadata``
       followed by ``Severity: High`` and ``Affected versions: ...`` lines.
       One advisory per SVE; CVE attached when the page provides the pairing.
    """
    out: list[VendorAdvisory] = []
    text = sub_div.get_text("\n", strip=True)
    lines = [ln.strip() for ln in text.split("\n") if ln.strip()]

    # Phase 1: Google patches — severity-grouped CVE lists.
    # Stop conditions: hit a Samsung-section marker, or hit a non-CVE-list section
    # like "Already included in previous updates" / "Not applicable to Samsung devices".
    current_severity: str | None = None
    in_samsung = False
    samsung_marker_idx: int | None = None
    for i, line in enumerate(lines):
        low = line.lower()
        # Samsung marker takes priority over generic "Google patches" mention
        # because the transition line "Along with Google patches, Samsung Mobile
        # provides N Samsung Vulnerabilities..." mentions both.
        if "samsung vulnerabilities" in low or low.startswith("samsung patches"):
            in_samsung = True; current_severity = None
            samsung_marker_idx = i
            break
        if low.startswith("already included") or low.startswith("not applicable"):
            # Suppress severity inheritance for the post-table sections.
            current_severity = None
            continue
        if line in ("Critical", "High", "Moderate", "Medium", "Low"):
            current_severity = line if line != "Medium" else "Moderate"
            continue
        if current_severity is None:
            continue  # skip preamble lines without a severity context
        for cve in _CVE_RE.findall(line):
            out.append(VendorAdvisory(
                cve_id=cve, vendor="samsung",
                vendor_advisory_id=smr_id,
                severity=current_severity,
                technology_area="Google Patch",
                description=None,
            ))

    # Phase 2: Samsung SVE entries — multi-line per advisory.
    if in_samsung and samsung_marker_idx is not None:
        idx = samsung_marker_idx + 1
        while idx < len(lines):
            line = lines[idx]
            m = _SVE_PAIR_RE.search(line)
            if m:
                sve_id = m.group(1)
                cve_id = m.group(2)  # may be None when SVE has no public CVE pair
                # Description is whatever follows the colon on this line.
                desc = ""
                colon = line.find(":", m.end())
                if colon != -1:
                    desc = line[colon + 1:].strip()
                # Look ahead a few lines for Severity / Affected versions.
                severity = None
                affected: list[str] = []
                lookahead = lines[idx + 1: idx + 8]
                for la in lookahead:
                    sm = _SEV_LINE_RE.match(la)
                    if sm:
                        severity = sm.group(1).strip()
                        if severity == "Medium":
                            severity = "Moderate"
                    am = _AFFECTED_LINE_RE.match(la)
                    if am:
                        affected = [s.strip() for s in re.split(r"[,;]", am.group(1)) if s.strip()]
                out.append(VendorAdvisory(
                    cve_id=cve_id, vendor="samsung",
                    vendor_advisory_id=sve_id,
                    severity=severity,
                    technology_area="Samsung Patch",
                    description=desc[:300] if desc else None,
                    affected_versions=affected,
                ))
            idx += 1
    return out
