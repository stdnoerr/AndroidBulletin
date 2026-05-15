"""CVE record enrichment from local NVD catalog (or NVD API as fallback).

Pulls structured data — long-form description, CWE IDs, reference URLs — from
``/home/stdnoerr/LinuxKernelAdventures/cve_catalog/`` (preferred) or the NVD
2.0 API on miss. Caches API responses to ``data/manifest_cache/nvd/``.

The output is fed into the LLM fix-finder prompt so the model can reason about
the vulnerability class (CWE) and the bug description — substantially more
context than the bulletin's three-letter `Type` field (RCE/EoP/etc.) provides.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import httpx

log = logging.getLogger(__name__)

LOCAL_CATALOG_ROOT = Path("/home/stdnoerr/LinuxKernelAdventures/cve_catalog/cves")
NVD_CACHE_ROOT = Path("data") / "manifest_cache" / "nvd"
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "absp/0.1 (Android Security Bulletin pipeline)"

_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")


@dataclass(slots=True)
class NVDRecord:
    cve_id: str
    description: str
    cwe_ids: list[str] = field(default_factory=list)
    cwe_names: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    source: str = ""           # 'local-catalog' | 'nvd-api' | 'cache'

    def has_signal(self) -> bool:
        return bool(self.description or self.cwe_ids)


def fetch_record(cve_id: str, *, allow_network: bool = True) -> NVDRecord | None:
    """Return enrichment data for ``cve_id``, or ``None`` if unavailable.

    Lookup order:
    1. Local catalog at ``LOCAL_CATALOG_ROOT/<year>/<bucket>/CVE-X.json``.
    2. On-disk cache at ``NVD_CACHE_ROOT/<CVE>.json`` (from prior NVD-API hits).
    3. NVD 2.0 API (only if ``allow_network=True``).
    """
    m = _CVE_RE.match(cve_id)
    if not m:
        return None

    rec = _try_local_catalog(cve_id, m)
    if rec is not None:
        return rec

    rec = _try_nvd_cache(cve_id)
    if rec is not None:
        return rec

    if allow_network:
        rec = _try_nvd_api(cve_id)
        if rec is not None:
            return rec

    return None


# ---------------------------------------------------------------------------
# Local catalog parser (CVE Project record format, Schema 5.x)
# ---------------------------------------------------------------------------

def _try_local_catalog(cve_id: str, m: re.Match) -> NVDRecord | None:
    year, num = m.group(1), m.group(2)
    bucket = f"{num[:-3]}xxx" if len(num) >= 4 else "xxx"
    path = LOCAL_CATALOG_ROOT / year / bucket / f"{cve_id}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        log.warning("nvd: local %s parse failed: %s", path, e)
        return None
    return _parse_cve_record(cve_id, data, source="local-catalog")


def _parse_cve_record(cve_id: str, data: dict, *, source: str) -> NVDRecord:
    """Parse a CVE Project record (Schema 5.x). Both the local catalog and the
    NVD 2.0 API return records in this shape (NVD wraps them in a slightly
    different envelope, handled by the caller)."""
    cna = data.get("containers", {}).get("cna", {})
    descs = cna.get("descriptions", []) or []
    description = ""
    for d in descs:
        if d.get("lang", "").lower().startswith("en"):
            description = d.get("value", "")
            break
    if not description and descs:
        description = descs[0].get("value", "")

    cwe_ids: list[str] = []
    cwe_names: list[str] = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            cid = d.get("cweId")
            if cid and cid not in cwe_ids:
                cwe_ids.append(cid)
                cwe_names.append(d.get("description", "") or "")

    refs: list[str] = []
    for r in cna.get("references", []) or []:
        u = r.get("url")
        if u and u not in refs:
            refs.append(u)

    return NVDRecord(
        cve_id=cve_id, description=description,
        cwe_ids=cwe_ids, cwe_names=cwe_names, references=refs,
        source=source,
    )


# ---------------------------------------------------------------------------
# NVD 2.0 API + on-disk cache
# ---------------------------------------------------------------------------

def _try_nvd_cache(cve_id: str) -> NVDRecord | None:
    p = NVD_CACHE_ROOT / f"{cve_id}.json"
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text())
    except json.JSONDecodeError:
        return None
    rec = _parse_nvd_api_response(cve_id, data)
    if rec:
        rec.source = "cache"
    return rec


def _try_nvd_api(cve_id: str) -> NVDRecord | None:
    NVD_CACHE_ROOT.mkdir(parents=True, exist_ok=True)
    url = f"{NVD_API_BASE}?cveId={cve_id}"
    try:
        resp = httpx.get(url, headers={"User-Agent": USER_AGENT}, timeout=20)
    except httpx.HTTPError as e:
        log.warning("nvd: api fetch failed for %s: %s", cve_id, e)
        return None
    if resp.status_code != 200:
        log.debug("nvd: api %s -> %d", cve_id, resp.status_code)
        return None
    data = resp.json()
    (NVD_CACHE_ROOT / f"{cve_id}.json").write_text(json.dumps(data, indent=2))
    rec = _parse_nvd_api_response(cve_id, data)
    if rec:
        rec.source = "nvd-api"
    return rec


def _parse_nvd_api_response(cve_id: str, data: dict) -> NVDRecord | None:
    """NVD 2.0 wraps the CVE Project record under
    ``vulnerabilities[0].cve``."""
    vulns = data.get("vulnerabilities", []) or []
    if not vulns:
        return None
    cve = vulns[0].get("cve", {})
    # NVD's shape is slightly different from the CVE Project schema 5.0 — they
    # provide ``descriptions`` and ``weaknesses`` at the top level of ``cve``,
    # not nested under ``containers.cna``. Translate both shapes.
    if "containers" in cve:
        return _parse_cve_record(cve_id, cve, source="nvd-api")

    description = ""
    for d in cve.get("descriptions", []) or []:
        if d.get("lang", "").lower().startswith("en"):
            description = d.get("value", "")
            break
    cwe_ids: list[str] = []
    cwe_names: list[str] = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            v = d.get("value", "")
            if v and v.startswith("CWE-") and v not in cwe_ids:
                cwe_ids.append(v)
                cwe_names.append("")
    refs = [r.get("url") for r in cve.get("references", []) or [] if r.get("url")]
    return NVDRecord(
        cve_id=cve_id, description=description,
        cwe_ids=cwe_ids, cwe_names=cwe_names, references=refs,
        source="nvd-api",
    )
