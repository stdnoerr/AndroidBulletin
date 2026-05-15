"""Bulletin HTML fetcher with raw snapshotting + amendment detection.

Each fetch stores the raw bytes under ``data/raw/<stream>/YYYY-MM-01/<sha256[:12]>.html``
and records a ``bulletin_run`` row. Re-fetching the same URL produces the same row
when the upstream bytes haven't changed; an amendment shows up as a new row with a
different ``html_sha256``.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

import httpx

from absp.db import store

log = logging.getLogger(__name__)

# Stream -> URL template. Starting in 2026, Google's bulletin paths add a year
# subdirectory ('/bulletin/2026/2026-04-01'); 2025 and earlier do not.
# `{year_dir}` resolves to '' for years < 2026 and '{year}/' for 2026+.
STREAM_URLS: dict[str, str] = {
    "android": "https://source.android.com/docs/security/bulletin/{year_dir}{month}",
    "pixel":   "https://source.android.com/docs/security/bulletin/pixel/{year_dir}{month}",
    # M3 streams (placeholders; resolved at ingest time per stream module):
    "samsung":  "https://security.samsungmobile.com/securityUpdate.smsb?year={year}&month={month_num}",
    "qualcomm": "https://docs.qualcomm.com/product/publicresources/securitybulletin/{month_lower}-{year}-bulletin.html",
    "mediatek": "https://corp.mediatek.com/product-security-bulletin/{Month}-{year}",
    "arm":      "https://developer.arm.com/Arm%20Security%20Center/Mali%20GPU%20Driver%20Vulnerabilities",
}

GOOGLE_STREAMS = {"android", "pixel"}

USER_AGENT = "absp/0.1 (Android Security Bulletin pipeline; +local-research)"
DEFAULT_TIMEOUT = 30.0


@dataclass(frozen=True, slots=True)
class FetchResult:
    stream: str
    month: str            # 'YYYY-MM-01'
    url: str
    status: int           # HTTP status
    html_path: Path | None
    html_sha256: str | None
    bulletin_run_id: int | None
    amended: bool         # True iff sha differs from prior run for the same (month, stream)


def normalize_month(month: str) -> str:
    """Accept YYYY-MM or YYYY-MM-01 and return YYYY-MM-01."""
    parts = month.split("-")
    if len(parts) == 2:
        return f"{parts[0]}-{parts[1]}-01"
    if len(parts) == 3:
        return f"{parts[0]}-{parts[1]}-01"
    raise ValueError(f"unrecognized month format: {month!r}")


def _month_components(month: str) -> dict[str, str]:
    """Build URL-template substitution dict from a normalized month string."""
    d = dt.date.fromisoformat(month)
    return {
        "month": month,
        "year": f"{d.year:04d}",
        # Google's bulletin paths gained a `/{year}/` subdir starting 2026.
        "year_dir": f"{d.year:04d}/" if d.year >= 2026 else "",
        "month_num": f"{d.month:02d}",
        "month_lower": d.strftime("%B").lower(),
        "Month": d.strftime("%B"),
    }


def build_url(stream: str, month: str) -> str:
    if stream not in STREAM_URLS:
        raise ValueError(f"unknown stream {stream!r}; known: {sorted(STREAM_URLS)}")
    return STREAM_URLS[stream].format(**_month_components(normalize_month(month)))


def _raw_dir(data_root: Path, stream: str, month: str) -> Path:
    p = data_root / "raw" / stream / month
    p.mkdir(parents=True, exist_ok=True)
    return p


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# devsite pages embed CSP nonces and shuffle feature-flag arrays per request,
# so a hash of the full page is not stable. We hash only the article body — the
# part that actually changes when the bulletin is amended.
_ARTICLE_RE_GOOGLE = re.compile(
    rb'(<article\b[^>]*class="[^"]*devsite-article[^"]*"[^>]*>)(.*?)</article>',
    re.DOTALL | re.IGNORECASE,
)


def stable_content(stream: str, body: bytes) -> bytes:
    """Return the canonical, amendment-sensitive byte slice for hashing.

    For source.android.com we extract the ``<article class="devsite-article">``
    body. For other streams we fall back to the full body until per-stream
    extractors are added.
    """
    if stream in GOOGLE_STREAMS:
        m = _ARTICLE_RE_GOOGLE.search(body)
        if m is not None:
            return m.group(2)
    return body


def fetch_one(
    conn: sqlite3.Connection,
    *,
    stream: str,
    month: str,
    data_root: Path = Path("data"),
    client: httpx.Client | None = None,
) -> FetchResult:
    month = normalize_month(month)
    url = build_url(stream, month)
    own_client = client is None
    if own_client:
        client = httpx.Client(
            timeout=DEFAULT_TIMEOUT,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
    try:
        log.info("fetching %s %s -> %s", stream, month, url)
        resp = client.get(url)
    finally:
        if own_client:
            client.close()

    if resp.status_code == 404:
        log.warning("%s %s: 404 not yet published", stream, month)
        return FetchResult(stream, month, url, 404, None, None, None, False)
    resp.raise_for_status()

    body = resp.content
    sha = _sha256(stable_content(stream, body))
    out_dir = _raw_dir(data_root, stream, month)
    out_path = out_dir / f"{sha[:12]}.html"
    if not out_path.exists():
        out_path.write_bytes(body)

    prior = store.latest_bulletin_run(conn, month=month, stream=stream)
    amended = prior is not None and prior["html_sha256"] != sha

    run_id = store.upsert_bulletin_run(
        conn,
        month=month,
        stream=stream,
        url=url,
        html_sha256=sha,
        notes="amended" if amended else None,
    )
    if amended:
        log.warning("%s %s: HTML amended (sha %s -> %s)", stream, month, prior["html_sha256"][:12], sha[:12])
    return FetchResult(stream, month, url, resp.status_code, out_path, sha, run_id, amended)


def fetch_streams(
    conn: sqlite3.Connection,
    *,
    streams: list[str],
    month: str,
    data_root: Path = Path("data"),
) -> list[FetchResult]:
    results: list[FetchResult] = []
    with httpx.Client(
        timeout=DEFAULT_TIMEOUT,
        follow_redirects=True,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        for stream in streams:
            try:
                results.append(fetch_one(conn, stream=stream, month=month, data_root=data_root, client=client))
            except httpx.HTTPError as e:
                log.error("%s %s: fetch failed: %s", stream, month, e)
                results.append(FetchResult(stream, normalize_month(month), build_url(stream, month), -1, None, None, None, False))
    return results


def load_html(result: FetchResult) -> bytes:
    if result.html_path is None:
        raise FileNotFoundError(f"no html for {result.stream}/{result.month}")
    return result.html_path.read_bytes()
