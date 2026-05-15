"""Recovery for stale/internal bulletin URLs.

When the bulletin links a commit hash that 404s on Gitiles (typically because
Google's bulletin generator copy-pasted an internal ``googleplex-android-review``
SHA instead of the public-mirror SHA), we can often recover the *real* fix by
walking the project's public security-release branches for commits whose
``Bug:`` trailer matches the bulletin's buganizer ID.

This module is intentionally narrow: it only fires when we have BOTH a known
project (extracted from the bulletin's broken URL) AND a buganizer ID. It does
NOT speculate beyond the project — that is the M2 fix-finder's job for fully
private (``A-XXXX*``) references.
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import Iterable

import httpx

from absp.db import store
from absp.resolve.gitiles import GITILES_HOSTS, USER_AGENT, GitilesRef, _parse_commit, _strip_xssi, parse_url

log = logging.getLogger(__name__)

# Branches likely to contain bulletin backports for AOSP-hosted projects.
# Order: most recent first so high-confidence hits surface early.
DEFAULT_BRANCHES = (
    "android16-security-release",
    "android15-security-release",
    "android14-security-release",
    "android13-security-release",
    "android12L-security-release",
    "android12-security-release",
    "main",
)

MAX_COMMITS_PER_BRANCH = 2000   # 5x our typical bulletin window; tunable
PAGE_SIZE = 400


@dataclass(slots=True)
class RecoveryHit:
    cve_id: str
    project: str
    commit_hash: str
    branch: str
    subject: str
    bug_trailer: str
    author_date: str


def recover_via_bug_trailer(
    conn: sqlite3.Connection,
    *,
    branches: Iterable[str] = DEFAULT_BRANCHES,
) -> dict[str, int]:
    """For every CVE currently in fix_state='pending' with notes containing
    'gitiles 404', look up its bulletin reference URL, extract the project,
    pull its buganizer ID, and walk public security branches for matching
    Bug: trailers. Promote any hits to fix_commit rows.
    """
    candidates = _candidates(conn)
    log.info("recovery: %d CVEs to attempt", len(candidates))
    hits: list[RecoveryHit] = []
    searched_projects: set[tuple[str, str]] = set()  # (project, buganizer)

    with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        for c in candidates:
            project = c["project"]
            bug = c["buganizer_id"]
            cve_id = c["cve_id"]
            key = (project, bug)
            if key in searched_projects:
                # Multiple CVEs from the same project+bug; only walk once.
                continue
            searched_projects.add(key)
            for branch in branches:
                found = _walk_for_bug(client, project, branch, bug)
                if not found:
                    continue
                for c_data in found:
                    hits.append(RecoveryHit(
                        cve_id=cve_id, project=project, branch=branch,
                        commit_hash=c_data["commit"],
                        subject=(c_data.get("message") or "").splitlines()[0][:200],
                        bug_trailer=bug,
                        author_date=c_data.get("author", {}).get("time", ""),
                    ))
                # If we found something on this branch, also try the next branch
                # because a single CVE may have per-version backports — keep going
                # until we run out of branches.
            # End of branch loop for this candidate.

    # Persist hits.
    n_persisted = 0
    for h in hits:
        ref = GitilesRef(host="android.googlesource.com", project=h.project, sha=h.commit_hash)
        try:
            commit = _fetch_full_commit(ref)
        except (httpx.HTTPError, ValueError) as e:
            log.warning("recovery: failed to fetch %s/%s: %s", h.project, h.commit_hash[:12], e)
            continue
        store.upsert_fix_commit(
            conn,
            cve_id=h.cve_id,
            source="bug-trailer-recovery",
            confidence=0.9,           # high confidence: exact bug match on a public security branch
            project=commit.project,
            commit_hash=commit.commit_hash,
            subject=commit.subject,
            bug_trailer=commit.bug_trailer,
            author_name=commit.author_name,
            author_email=commit.author_email,
            author_date=commit.author_date,
            files_changed=commit.files_changed,
        )
        n_persisted += 1

    # Re-promote CVEs to confirmed and clear the 404 noise from notes.
    recovered_cve_ids = {h.cve_id for h in hits}
    for cve_id in recovered_cve_ids:
        conn.execute(
            """UPDATE cve SET fix_state = 'confirmed',
                              notes = ?,
                              updated_at = datetime('now')
               WHERE cve_id = ? AND fix_state = 'pending'""",
            ("stale bulletin URL; fix recovered via Bug:-trailer search", cve_id),
        )
        # Mark the offending URLs as known-stale-but-handled so future resolve
        # passes skip them entirely.
        conn.execute(
            """UPDATE cve_reference SET url_status = 'stale-recovered'
               WHERE cve_id = ? AND url_status = 'stale'""",
            (cve_id,),
        )

    return {
        "searched": len(searched_projects),
        "recovered": n_persisted,
        "remaining": len(candidates) - len(recovered_cve_ids),
    }


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------

def _candidates(conn: sqlite3.Connection) -> list[dict]:
    """CVEs eligible for recovery: pending state with a `cve_reference` whose
    URL has been observed to 404 (`url_status='stale'`) and which carries both
    a buganizer_id and a parseable Gitiles project."""
    rows = conn.execute(
        """SELECT c.cve_id, cr.buganizer_id, cr.url
           FROM cve c
           JOIN cve_reference cr ON cr.cve_id = c.cve_id
           WHERE c.fix_state = 'pending'
             AND cr.url_status = 'stale'
             AND cr.buganizer_id IS NOT NULL
             AND cr.url IS NOT NULL"""
    ).fetchall()
    out: list[dict] = []
    for r in rows:
        gref = parse_url(r["url"])
        if gref is None:
            continue
        out.append({
            "cve_id": r["cve_id"],
            "buganizer_id": r["buganizer_id"],
            "project": gref.project,
        })
    return out


def _walk_for_bug(client: httpx.Client, project: str, branch: str, bug: str,
                   max_commits: int = MAX_COMMITS_PER_BRANCH) -> list[dict]:
    """Walk a branch's commit log searching for `Bug: <bug>` trailers."""
    target = f"Bug: {bug}"
    hits: list[dict] = []
    fetched = 0
    next_token: str | None = None
    while fetched < max_commits:
        params = f"format=JSON&n={PAGE_SIZE}"
        if next_token:
            params += f"&s={next_token}"
        url = f"https://android.googlesource.com/{project}/+log/refs/heads/{branch}?{params}"
        try:
            resp = client.get(url)
        except httpx.HTTPError as e:
            log.debug("walk %s@%s: %s", project, branch, e)
            return hits
        if resp.status_code == 404:
            return hits  # branch doesn't exist on this project
        if resp.status_code != 200:
            return hits
        data = _strip_xssi(resp.text)
        batch = data.get("log", [])
        if not batch:
            break
        for c in batch:
            msg = c.get("message") or ""
            if target in msg:
                hits.append(c)
        fetched += len(batch)
        next_token = data.get("next")
        if not next_token:
            break
    return hits


def _fetch_full_commit(ref: GitilesRef):
    """Fetch full commit metadata (re-uses gitiles cache via fetch_commit)."""
    from absp.resolve.gitiles import fetch_commit  # local import avoids cycles
    return fetch_commit(ref)
