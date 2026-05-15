"""Gitiles JSON client.

Resolves AOSP commit URLs (``https://<host>/<project>/+/<sha>``) to commit
metadata via Gitiles' ``?format=JSON`` endpoint, with on-disk caching keyed by
``(host, project, sha)``. The JSON response is prefixed with ``)]}'\\n`` to
defeat naive XSSI attacks; the client strips it.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import httpx

from absp.db import store

log = logging.getLogger(__name__)

GITILES_HOSTS = {"android.googlesource.com"}
USER_AGENT = "absp/0.1 (Android Security Bulletin pipeline)"

# Matches: https://<host>/<project_path>/+/<sha>(/<extra>)?  with optional /extra/.
_GITILES_URL_RE = re.compile(
    r"^https?://(?P<host>[^/]+)/(?P<project>.+?)/\+/(?P<sha>[0-9a-fA-F]{7,40})(?:/.*)?$"
)


@dataclass(slots=True)
class GitilesCommit:
    host: str
    project: str
    commit_hash: str          # full 40-char SHA
    subject: str
    message: str
    author_name: str
    author_email: str
    author_date: str          # ISO-8601 UTC
    committer_date: str
    bug_trailer: str | None   # value of `Bug:` if present
    parents: list[str]
    files_changed: list[str]
    file_changes: list[dict]  # raw diff_tree_entries
    raw: dict                 # the original JSON payload (cached)


@dataclass(frozen=True, slots=True)
class GitilesRef:
    host: str
    project: str
    sha: str


def parse_url(url: str) -> GitilesRef | None:
    """Parse a Gitiles commit URL. Returns None if not Gitiles-shaped."""
    m = _GITILES_URL_RE.match(url)
    if m is None:
        return None
    if m["host"] not in GITILES_HOSTS:
        return None
    return GitilesRef(host=m["host"], project=m["project"], sha=m["sha"])


def _cache_path(cache_root: Path, ref: GitilesRef) -> Path:
    p = cache_root / "gitiles" / ref.host / ref.project / f"{ref.sha}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def fetch_commit(
    ref: GitilesRef,
    *,
    cache_root: Path = Path("data") / "manifest_cache",
    client: httpx.Client | None = None,
    force: bool = False,
) -> GitilesCommit:
    cache = _cache_path(cache_root, ref)
    if cache.exists() and not force:
        raw = json.loads(cache.read_text())
    else:
        own_client = client is None
        if own_client:
            client = httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT})
        try:
            from absp.resolve.ratelimit import gitiles_default
            url = f"https://{ref.host}/{ref.project}/+/{ref.sha}?format=JSON"
            log.debug("gitiles GET %s", url)
            # Token-bucket + 429-retry-with-backoff (mirrors the walker's path).
            resp = _get_with_429_retry(client, url, gitiles_default(), tag=f"{ref.project}/{ref.sha[:12]}")
        finally:
            if own_client:
                client.close()
        if resp is None:
            raise httpx.HTTPError("gitiles fetch exhausted retries")
        resp.raise_for_status()
        raw = _strip_xssi(resp.text)
        cache.write_text(json.dumps(raw, indent=2))

    return _parse_commit(ref, raw)


def _get_with_429_retry(client: httpx.Client, url: str, rate_limiter, *, tag: str,
                         attempts: int = 4) -> httpx.Response | None:
    import time
    delay = 1.0
    for attempt in range(attempts):
        rate_limiter.acquire()
        try:
            resp = client.get(url)
        except httpx.HTTPError as e:
            log.warning("gitiles transport error for %s: %s", tag, e)
            return None
        if resp.status_code != 429:
            return resp
        retry_after = resp.headers.get("Retry-After")
        sleep_for = float(retry_after) if (retry_after and retry_after.isdigit()) else delay
        log.info("gitiles 429 backoff %s attempt %d/%d (sleep %.1fs)",
                 tag, attempt + 1, attempts, sleep_for)
        time.sleep(sleep_for)
        delay *= 2
    return resp


@dataclass(slots=True)
class FetchManyResult:
    found: dict[GitilesRef, GitilesCommit]
    missing: list[GitilesRef]      # 404s — likely embargo race, retry later
    errored: list[tuple[GitilesRef, str]]  # other failures (timeout, 5xx, parse errors)


def fetch_many(
    refs: Iterable[GitilesRef],
    *,
    cache_root: Path = Path("data") / "manifest_cache",
) -> FetchManyResult:
    found: dict[GitilesRef, GitilesCommit] = {}
    missing: list[GitilesRef] = []
    errored: list[tuple[GitilesRef, str]] = []
    with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        for ref in refs:
            try:
                found[ref] = fetch_commit(ref, cache_root=cache_root, client=client)
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 404:
                    # Causes, in rough order of likelihood:
                    #  - bulletin links a stale/rebased SHA (most common when
                    #    seen long after publication)
                    #  - internal-only hash leaked into the public bulletin
                    #  - genuine embargo race (commit not yet pushed publicly;
                    #    only plausible within ~3 months of bulletin publication)
                    log.warning("gitiles 404 (stale bulletin URL or pending push): %s/%s/%s",
                                ref.host, ref.project, ref.sha[:12])
                    missing.append(ref)
                else:
                    log.error("gitiles HTTP %d for %s: %s", e.response.status_code, ref, e)
                    errored.append((ref, f"HTTP {e.response.status_code}"))
            except (httpx.HTTPError, ValueError) as e:
                log.error("gitiles fetch failed for %s: %s", ref, e)
                errored.append((ref, str(e)))
    return FetchManyResult(found=found, missing=missing, errored=errored)


def _strip_xssi(text: str) -> dict:
    text = text.lstrip()
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else text[4:]
    return json.loads(text)


_BUG_TRAILER_RE = re.compile(r"^\s*Bug:\s*([0-9,\s]+)\s*$", re.MULTILINE)


def _parse_commit(ref: GitilesRef, raw: dict) -> GitilesCommit:
    msg = raw.get("message", "")
    subject = msg.split("\n", 1)[0].strip()

    bug = None
    m = _BUG_TRAILER_RE.search(msg)
    if m:
        # Take the first numeric bug ID; some commits list multiple comma-separated.
        nums = re.findall(r"\d+", m.group(1))
        if nums:
            bug = nums[0]

    diff_entries = raw.get("tree_diff", []) or raw.get("diff_tree_entries", [])
    files = [e.get("new_path") or e.get("old_path") for e in diff_entries]
    files = [f for f in files if f]

    author = raw.get("author", {})
    committer = raw.get("committer", {})

    return GitilesCommit(
        host=ref.host,
        project=ref.project,
        commit_hash=raw.get("commit", ref.sha),
        subject=subject,
        message=msg,
        author_name=author.get("name", ""),
        author_email=author.get("email", ""),
        author_date=_normalize_time(author.get("time", "")),
        committer_date=_normalize_time(committer.get("time", "")),
        bug_trailer=bug,
        parents=list(raw.get("parents", [])),
        files_changed=files,
        file_changes=diff_entries,
        raw=raw,
    )


def _normalize_time(s: str) -> str:
    """Gitiles emits 'Tue Dec 10 21:54:36 2024 +0000'; convert to ISO-8601."""
    if not s:
        return ""
    try:
        d = dt.datetime.strptime(s, "%a %b %d %H:%M:%S %Y %z")
        return d.astimezone(dt.UTC).isoformat(timespec="seconds")
    except ValueError:
        return s  # leave it raw if format is unexpected


# ---------------------------------------------------------------------------
# DB integration
# ---------------------------------------------------------------------------

def resolve_bulletin_links(conn: sqlite3.Connection, *, cache_root: Path = Path("data") / "manifest_cache") -> dict[str, int]:
    """For every cve_reference of type 'aosp-commit' or 'gerrit' with a URL,
    fetch commit metadata and upsert a fix_commit row.

    URLs whose ``cve_reference.url_status`` is 'stale-recovered' are skipped —
    they 404'd previously and the recovery pass found a usable substitute.

    A fresh 404 is treated as a stale bulletin URL or pending public push: the
    CVE's ``fix_state`` is rewound to ``pending`` so the next pipeline run will
    retry, and the caller (CLI) typically follows up with the recovery pass.
    """
    cur = conn.execute(
        """SELECT cve_id, url FROM cve_reference
           WHERE ref_type IN ('aosp-commit','gerrit') AND url IS NOT NULL
             AND url_status != 'stale-recovered'"""
    )
    rows = cur.fetchall()
    skipped_known_stale = conn.execute(
        """SELECT COUNT(*) FROM cve_reference
           WHERE ref_type IN ('aosp-commit','gerrit') AND url IS NOT NULL
             AND url_status = 'stale-recovered'"""
    ).fetchone()[0]
    refs: dict[GitilesRef, list[str]] = {}  # ref -> list of cve_ids
    url_by_ref: dict[GitilesRef, str] = {}
    for r in rows:
        gref = parse_url(r["url"])
        if gref is None:
            continue
        refs.setdefault(gref, []).append(r["cve_id"])
        url_by_ref[gref] = r["url"]

    result = fetch_many(refs.keys(), cache_root=cache_root)
    n_fix = 0
    for gref, cve_ids in refs.items():
        commit = result.found.get(gref)
        if commit is None:
            continue
        # Mark the cve_reference rows as 'ok' so future runs can tell them apart
        # from never-fetched URLs.
        conn.execute(
            "UPDATE cve_reference SET url_status = 'ok' WHERE url = ?",
            (url_by_ref[gref],),
        )
        for cid in cve_ids:
            store.upsert_fix_commit(
                conn,
                cve_id=cid,
                source="bulletin-link",
                confidence=1.0,
                project=commit.project,
                commit_hash=commit.commit_hash,
                subject=commit.subject,
                bug_trailer=commit.bug_trailer,
                author_name=commit.author_name,
                author_email=commit.author_email,
                author_date=commit.author_date,
                files_changed=commit.files_changed,
            )
            n_fix += 1

    # Mark stale (404) URLs so the recovery pass can target them precisely.
    for ref in result.missing:
        conn.execute(
            "UPDATE cve_reference SET url_status = 'stale' WHERE url = ?",
            (url_by_ref[ref],),
        )

    # Rewind CVEs whose every linked URL is missing. These need a re-run.
    missing_cves: set[str] = set()
    for ref in result.missing:
        missing_cves.update(refs.get(ref, []))
    rewound = 0
    for cid in missing_cves:
        # Has any successful fix_commit row from another URL? Then leave it alone.
        has_any = conn.execute(
            "SELECT 1 FROM fix_commit WHERE cve_id = ? LIMIT 1", (cid,)
        ).fetchone()
        if has_any:
            continue
        conn.execute(
            """UPDATE cve SET fix_state = 'pending',
                              notes = COALESCE(notes || ' | ', '') || ?,
                              updated_at = datetime('now')
               WHERE cve_id = ? AND fix_state = 'confirmed'""",
            (f"gitiles 404 at resolve: stale bulletin URL or pending public push", cid),
        )
        rewound += 1

    return {
        "refs_resolved": len(result.found),
        "fix_commits": n_fix,
        "total_refs": len(refs),
        "missing_404": len(result.missing),
        "rewound_to_pending": rewound,
        "errored": len(result.errored),
        "skipped_known_stale": skipped_known_stale,
    }
