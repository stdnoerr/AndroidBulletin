"""Parser for source.android.com Android + Pixel security bulletins.

Locates the ``<article class="devsite-article">`` body, walks the H2/H3 hierarchy,
and emits one parsed CVE row per table row in each section. Column identification
is by header text (CVE / References / Type / Severity / Subcomponent / Updated AOSP
versions) so the parser survives class/style refactors.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup, NavigableString, Tag

log = logging.getLogger(__name__)

# Column-header text → canonical key.
COLUMN_ALIASES: dict[str, str] = {
    "cve": "cve_id",
    "references": "references",
    "type": "type",
    "severity": "severity",
    "subcomponent": "subcomponent",
    "updated aosp versions": "affected_versions",
    "updated google play system versions": "affected_versions",
    "updated versions": "affected_versions",
}

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CVE_FINDALL_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# Section headings whose tables don't list per-CVE rows. Skipping them silently
# avoids spurious 'no CVE column' warnings.
NON_CVE_TABLE_SECTIONS = frozenset({
    "Kernel LTS",
    "Versions",
})


@dataclass(slots=True)
class ParsedReference:
    raw_text: str                    # full token incl any trailing '*'
    is_private: bool = False
    buganizer_id: str | None = None  # parsed from 'A-XXXX'
    vendor_advisory_id: str | None = None  # 'QC-CR#3731804', 'M-ALPS09625423', 'SMR-...'
    url: str | None = None           # public commit / vendor advisory URL (None for #asterisk)
    label: str | None = None         # link text when present, e.g. 'Upstream kernel'


@dataclass(slots=True)
class ParsedCVE:
    cve_id: str
    bulletin_section: str            # "2025-04-05 / Kernel"
    bulletin_section_h2: str         # "2025-04-05 security patch level vulnerability details"
    bulletin_section_h3: str         # "Kernel"
    references: list[ParsedReference] = field(default_factory=list)
    type: str | None = None
    severity: str | None = None
    subcomponent: str | None = None
    affected_versions: list[str] | None = None
    raw_row: dict[str, str] = field(default_factory=dict)  # original cell text for debugging


@dataclass(slots=True)
class ParsedBulletin:
    month: str                       # 'YYYY-MM-01' (caller supplies; not parsed from HTML)
    stream: str                      # 'android' | 'pixel'
    cves: list[ParsedCVE] = field(default_factory=list)
    sections_seen: list[str] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def parse_bulletin(html: bytes | str, *, month: str, stream: str) -> ParsedBulletin:
    soup = BeautifulSoup(html, "lxml")
    article = soup.find("article", class_=re.compile(r"\bdevsite-article\b"))
    if article is None:
        raise ValueError("could not find <article class='devsite-article'> — bulletin HTML structure changed?")

    bulletin = ParsedBulletin(month=month, stream=stream)
    current_h2 = ""
    for el in article.descendants:
        if not isinstance(el, Tag):
            continue
        if el.name == "h2":
            current_h2 = _heading_text(el)
        elif el.name == "h3" and current_h2:
            section_h3 = _heading_text(el)
            section_path = f"{current_h2} / {section_h3}"
            table = _next_section_table(el)
            if table is None:
                continue
            try:
                rows = _parse_table(table, section_h3=section_h3, section_h2=current_h2,
                                    section_path=section_path)
            except _SkipTable as s:
                if section_h3 not in NON_CVE_TABLE_SECTIONS:
                    bulletin.parser_warnings.append(f"skipped {section_path}: {s}")
                continue
            bulletin.sections_seen.append(section_path)
            bulletin.cves.extend(rows)
    return bulletin


class _SkipTable(Exception):
    pass


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _heading_text(h: Tag) -> str:
    """Get heading text with all internal whitespace runs collapsed to single spaces.

    Bulletin headings sometimes wrap mid-phrase (e.g. ``<h3>Google Play system\n  updates</h3>``);
    BeautifulSoup's ``strip=True`` only trims leading/trailing whitespace, leaving the
    internal newlines + indentation that pollute downstream grouping.
    """
    return re.sub(r"\s+", " ", h.get_text(" ", strip=True))


def _next_section_table(h3: Tag) -> Tag | None:
    """Return the first <table> following an <h3>, stopping at the next h2/h3."""
    el = h3
    while True:
        el = el.find_next_sibling()
        if el is None:
            return None
        if isinstance(el, Tag):
            if el.name in ("h2", "h3"):
                return None
            if el.name == "table":
                return el


def _parse_table(table: Tag, *, section_h3: str, section_h2: str, section_path: str) -> list[ParsedCVE]:
    rows = table.find_all("tr")
    if not rows:
        raise _SkipTable("no rows")
    header_cells = rows[0].find_all(["th", "td"])
    headers_raw = [c.get_text(" ", strip=True) for c in header_cells]
    headers_canon = [COLUMN_ALIASES.get(h.lower()) for h in headers_raw]
    if "cve_id" not in headers_canon:
        raise _SkipTable(f"no 'CVE' column (headers={headers_raw})")
    if "references" not in headers_canon:
        # 'Google Play system updates' tables list (Subcomponent, CVE) without references.
        # We still emit rows; references list will be empty.
        log.debug("no References column in %s (headers=%s)", section_path, headers_raw)

    out: list[ParsedCVE] = []
    for tr in rows[1:]:
        cells = tr.find_all(["th", "td"])
        if not cells:
            continue
        # Pad / truncate to header length so zip is safe.
        if len(cells) < len(headers_canon):
            cells = cells + [None] * (len(headers_canon) - len(cells))

        row_data: dict[str, Tag | None] = {}
        raw_text: dict[str, str] = {}
        for canon, raw_h, cell in zip(headers_canon, headers_raw, cells):
            if cell is None:
                continue
            key = canon or _slug(raw_h)
            row_data[key] = cell
            raw_text[key] = cell.get_text(" ", strip=True) if isinstance(cell, Tag) else ""

        cve_text = raw_text.get("cve_id", "").strip()
        # A single cell may list several CVEs ('CVE-2025-26420, CVE-2025-26425' in
        # Google Play system updates rows). Emit one ParsedCVE per CVE.
        cve_ids = CVE_FINDALL_RE.findall(cve_text) or ([cve_text] if CVE_RE.match(cve_text) else [])
        if not cve_ids:
            log.debug("skipping non-CVE row in %s: %r", section_path, cve_text)
            continue

        refs = _parse_references_cell(row_data.get("references")) if row_data.get("references") else []
        affected = _split_versions(raw_text.get("affected_versions", ""))

        for cid in cve_ids:
            out.append(ParsedCVE(
                cve_id=cid,
                bulletin_section=section_path,
                bulletin_section_h2=section_h2,
                bulletin_section_h3=section_h3,
                references=list(refs),  # copy per CVE so downstream mutations don't bleed
                type=raw_text.get("type") or None,
                severity=_normalize_severity(raw_text.get("severity")),
                subcomponent=raw_text.get("subcomponent") or None,
                affected_versions=affected,
                raw_row=raw_text,
            ))
    return out


_REF_TOKEN_RE = re.compile(
    r"""
    (?P<aosp>A-\d{4,12})            # 'A-273469549'
    | (?P<qc>QC-CR\#\d+)            # 'QC-CR#3731804'
    | (?P<mtk>M-ALPS\d+)            # 'M-ALPS09625423'
    | (?P<smr>SMR-\d{4}-\d{2}-\d+)
    | (?P<bracket>\[\s*\d+\s*\])    # '[ 2 ]' multi-link marker
    | (?P<asterisk>\*)
    | (?P<phrase>Upstream\ kernel|MediaTek\ Bug\ ID|MediaTek\ Bulletin)
    """,
    re.VERBOSE | re.IGNORECASE,
)


def _parse_references_cell(cell: Tag) -> list[ParsedReference]:
    """Extract references from a multi-token cell.

    A typical cell looks like one of::

        A-373357090                                  # 1 commit
        A-378870958 Upstream kernel                  # 1 commit, label 'Upstream kernel'
        A-382243530 Upstream kernel [ 2 ]            # 2 commits (labels 'Upstream kernel' + '2')
        A-360838273 [ 2 ] [ 3 ] [ 4 ] [ 5 ] [ 6 ]    # 6 commits (per-Android-version backports)
        A-393950961 M-ALPS09625423 *                 # 1 buganizer + 1 vendor ID, private
        A-372003347 QC-CR#3731804                    # 1 buganizer + 1 vendor ID, both linked

    Each id token may map to a hyperlink in the cell. Multiple commit links
    associated with the same buganizer ID emit multiple ParsedReference rows
    (one per URL) sharing the buganizer_id, distinguished by ``raw_text``
    (``A-XXX``, ``A-XXX [2]``, ``A-XXX [3]``, ...).
    """
    refs: list[ParsedReference] = []
    text = cell.get_text(" ", strip=True)

    # Build per-link metadata (text + href). Skip #asterisk navigational links.
    link_by_text: dict[str, str] = {}
    public_links: list[tuple[str, str]] = []  # (label, href)
    for a in cell.find_all("a"):
        href = a.get("href", "")
        ltext = a.get_text(" ", strip=True)
        if href and href != "#asterisk":
            link_by_text.setdefault(ltext, href)
            public_links.append((ltext, href))

    has_asterisk = bool(cell.find("a", href="#asterisk")) or "*" in text

    # Walk explicit ID tokens (A-, QC-, M-, SMR-) once each, in cell order.
    id_tokens: list[tuple[str, str]] = []  # (kind, raw_token)
    seen: set[str] = set()
    for m in _REF_TOKEN_RE.finditer(text):
        kind = next(k for k, v in m.groupdict().items() if v is not None)
        token = m.group(0)
        if kind in ("bracket", "phrase", "asterisk"):
            continue
        if token in seen:
            continue
        seen.add(token)
        id_tokens.append((kind, token))

    # Pair public links with ID tokens. Strategy:
    # 1. Each ID token gets the link whose text matches it (most precise).
    # 2. If an A-id has no direct link match but the cell contains public links
    #    not yet consumed (e.g., labelled 'Upstream kernel' or '2'), they are
    #    *all* attributed to that A-id (per-version backports).
    # 3. Vendor IDs (QC-/M-/SMR-) only take a link if the link text matches them.
    consumed_links: set[int] = set()  # indices into public_links

    aosp_token: str | None = None  # 'A-XXXX' raw text, if present
    aosp_kind = None
    for kind, tok in id_tokens:
        if kind == "aosp":
            aosp_token = tok
            aosp_kind = kind
            break

    for kind, tok in id_tokens:
        if kind == "aosp":
            urls_for_token: list[str] = []
            for i, (label, href) in enumerate(public_links):
                if label == tok:
                    urls_for_token.append(href)
                    consumed_links.add(i)
            # Promote any not-yet-consumed public links to this A-id (per-version
            # backports labelled 'Upstream kernel' / '2' / '3' / ...).
            for i, (label, href) in enumerate(public_links):
                if i in consumed_links:
                    continue
                # Skip links that match a *vendor* token text — those go with the
                # vendor reference instead.
                if any(label == vtok for vk, vtok in id_tokens if vk in ("qc", "mtk", "smr")):
                    continue
                urls_for_token.append(href)
                consumed_links.add(i)

            if urls_for_token:
                for idx, url in enumerate(urls_for_token, start=1):
                    raw = tok if idx == 1 else f"{tok} [{idx}]"
                    if has_asterisk:
                        raw += " *"
                    refs.append(ParsedReference(
                        raw_text=raw,
                        is_private=has_asterisk and url is None,  # always False here; URL exists
                        buganizer_id=tok[2:],
                        url=url,
                    ))
            else:
                # No public commit URLs attached → private buganizer pointer.
                raw = f"{tok} *" if has_asterisk else tok
                refs.append(ParsedReference(
                    raw_text=raw, is_private=has_asterisk,
                    buganizer_id=tok[2:], url=None,
                ))
        elif kind in ("qc", "mtk", "smr"):
            url = link_by_text.get(tok)
            if url is not None:
                idx = next((i for i, (lbl, h) in enumerate(public_links) if h == url and lbl == tok), None)
                if idx is not None:
                    consumed_links.add(idx)
            raw = f"{tok} *" if has_asterisk and url is None else tok
            refs.append(ParsedReference(
                raw_text=raw,
                is_private=has_asterisk and url is None,
                vendor_advisory_id=tok,
                url=url,
            ))

    return refs


def _split_versions(text: str) -> list[str] | None:
    """'13, 14, 15' → ['13','14','15'].  Empty → None."""
    if not text:
        return None
    parts = [p.strip() for p in re.split(r"[,;]", text) if p.strip()]
    return parts or None


_SEVERITY_NORM = {
    "critical": "Critical",
    "high": "High",
    "moderate": "Moderate",
    "medium": "Moderate",
    "low": "Low",
}


def _normalize_severity(s: str | None) -> str | None:
    if not s:
        return None
    return _SEVERITY_NORM.get(s.strip().lower(), s.strip())


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
