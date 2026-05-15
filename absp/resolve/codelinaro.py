"""CodeLinaro (GitLab) commit resolver.

Qualcomm's open-source kernel/audio/camera driver fixes are hosted at
``git.codelinaro.org`` (a GitLab instance), not at AOSP's Gitiles. URLs look
like ``https://git.codelinaro.org/<project_path>/-/commit/<sha>`` and GitLab
serves the same path with a trailing ``.patch`` as a raw mailbox-format patch
— which is everything we need (subject, author, message, files, hunks)
without needing the GitLab API or auth.

The Gitiles path in ``gitiles.py`` rejects these URLs early at ``parse_url``,
so the bulletin links resolve to ``ref_type='aosp-commit'`` and bump the CVE
to ``fix_state='confirmed'`` while leaving zero ``fix_commit`` rows behind.
This module fills that gap.
"""
from __future__ import annotations

import logging
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import httpx

from absp.db import store

log = logging.getLogger(__name__)

CODELINARO_HOSTS = {"git.codelinaro.org"}
USER_AGENT = "absp/0.1 (Android Security Bulletin pipeline)"

# https://<host>/<project_path>/-/commit/<sha>(...)
_URL_RE = re.compile(
    r"^https?://(?P<host>[^/]+)/(?P<project>.+?)/-/commit/(?P<sha>[0-9a-fA-F]{7,40})(?:[/?#].*)?$"
)


@dataclass(frozen=True, slots=True)
class CodeLinaroRef:
    host: str
    project: str
    sha: str


@dataclass(slots=True)
class CodeLinaroCommit:
    host: str
    project: str
    commit_hash: str
    subject: str
    message: str
    author_name: str
    author_email: str
    author_date: str          # ISO-8601 UTC
    bug_trailer: str | None   # value of `Bug:` or `CRs-Fixed:` if present
    files_changed: list[str]
    insertions: int
    deletions: int


def parse_url(url: str) -> CodeLinaroRef | None:
    m = _URL_RE.match(url)
    if m is None:
        return None
    if m["host"] not in CODELINARO_HOSTS:
        return None
    return CodeLinaroRef(host=m["host"], project=m["project"], sha=m["sha"])


def _cache_path(cache_root: Path, ref: CodeLinaroRef) -> Path:
    p = cache_root / "codelinaro" / ref.host / ref.project / f"{ref.sha}.patch"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _fetch_patch(ref: CodeLinaroRef, *, cache_root: Path,
                  client: httpx.Client) -> str | None:
    cache = _cache_path(cache_root, ref)
    if cache.exists():
        return cache.read_text(errors="replace")
    url = f"https://{ref.host}/{ref.project}/-/commit/{ref.sha}.patch"
    log.debug("codelinaro GET %s", url)
    delay = 1.0
    for attempt in range(4):
        try:
            resp = client.get(url)
        except httpx.HTTPError as e:
            log.warning("codelinaro transport error for %s: %s", ref.sha[:12], e)
            return None
        if resp.status_code == 200:
            text = resp.text
            cache.write_text(text)
            return text
        if resp.status_code == 404:
            log.warning("codelinaro 404 (stale or rebased): %s/%s/%s",
                        ref.host, ref.project, ref.sha[:12])
            return None
        if resp.status_code in (429, 503):
            sleep_for = float(resp.headers.get("Retry-After", delay))
            log.info("codelinaro %d backoff sha=%s attempt %d/4 (sleep %.1fs)",
                     resp.status_code, ref.sha[:12], attempt + 1, sleep_for)
            time.sleep(sleep_for)
            delay *= 2
            continue
        log.warning("codelinaro HTTP %d for %s", resp.status_code, ref.sha[:12])
        return None
    return None


# Mailbox patch headers are loose; tolerate quoted-printable wrapping etc.
_FROM_HEADER_RE = re.compile(r"^From:\s*(.+?)$", re.MULTILINE)
_DATE_HEADER_RE = re.compile(r"^Date:\s*(.+?)$", re.MULTILINE)
_SUBJECT_HEADER_RE = re.compile(
    r"^Subject:\s*(?:\[PATCH(?:[^\]]*)\]\s*)?(.+?)$", re.MULTILINE)
_DIFF_FILE_RE = re.compile(r"^diff --git a/(\S+) b/\S+", re.MULTILINE)
_BUG_TRAILER_RE = re.compile(r"^\s*Bug:\s*([0-9,\s]+)\s*$", re.MULTILINE)
_CRS_FIXED_RE = re.compile(r"^\s*CRs-Fixed:\s*(\S+)\s*$", re.MULTILINE)
_HUNK_PLUS_RE = re.compile(r"^\+(?!\+\+)", re.MULTILINE)
_HUNK_MINUS_RE = re.compile(r"^-(?!--)", re.MULTILINE)


def _parse_email_address(s: str) -> tuple[str, str]:
    """'Pranav Sanwal <quic_psanwal@quicinc.com>' → ('Pranav Sanwal', 'quic_...')."""
    m = re.match(r"^(.*?)\s*<([^>]+)>\s*$", s)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    return "", s.strip()


def _parse_rfc2822_date(s: str) -> str:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(s).astimezone().isoformat(timespec="seconds")
    except (TypeError, ValueError):
        return s


def parse_patch(ref: CodeLinaroRef, text: str) -> CodeLinaroCommit | None:
    # Patch text starts with "From <sha> Mon Sep 17 00:00:00 2001"
    # Followed by From:/Date:/Subject: headers, blank line, body, "---"
    # separator, file stats, then diff hunks.
    parts = text.split("\n---\n", 1)
    head = parts[0]

    from_m = _FROM_HEADER_RE.search(head)
    date_m = _DATE_HEADER_RE.search(head)
    subj_m = _SUBJECT_HEADER_RE.search(head)
    if not (from_m and subj_m):
        log.warning("codelinaro: malformed patch headers for %s", ref.sha[:12])
        return None

    name, email = _parse_email_address(from_m.group(1).strip())
    author_date = _parse_rfc2822_date(date_m.group(1).strip()) if date_m else ""
    subject = subj_m.group(1).strip()

    # Extract the message body: everything between the blank-line-after-headers
    # and the first "\n---\n" separator. Subject continuation lines (folded
    # whitespace) are concatenated by mailers; we take subject as-is and treat
    # the rest as body.
    body_start = head.find("\n\n")
    body = head[body_start + 2:].strip() if body_start != -1 else ""

    # Trailers: prefer Bug: (Android-side join key), fall back to CRs-Fixed:
    # which is what Qualcomm uses in its own kernel cherry-picks.
    bug = None
    bug_m = _BUG_TRAILER_RE.search(body)
    if bug_m:
        nums = re.findall(r"\d+", bug_m.group(1))
        if nums:
            bug = nums[0]
    if bug is None:
        crs_m = _CRS_FIXED_RE.search(body)
        if crs_m:
            bug = crs_m.group(1).strip()

    # Files + hunk stats from the diff portion.
    diff = parts[1] if len(parts) == 2 else ""
    files = _DIFF_FILE_RE.findall(diff)
    insertions = len(_HUNK_PLUS_RE.findall(diff))
    deletions = len(_HUNK_MINUS_RE.findall(diff))

    return CodeLinaroCommit(
        host=ref.host,
        project=ref.project,
        commit_hash=ref.sha,
        subject=subject,
        message=body,
        author_name=name,
        author_email=email,
        author_date=author_date,
        bug_trailer=bug,
        files_changed=files,
        insertions=insertions,
        deletions=deletions,
    )


def fetch_patch_text(project: str, sha: str, *,
                     cache_root: Path = Path("data") / "manifest_cache",
                     client: httpx.Client | None = None,
                     diff_only: bool = True) -> str:
    """Return the .patch text for a CodeLinaro commit. Cached on disk.
    Empty string if the patch can't be fetched.

    With ``diff_only=True`` (default), strips the mailbox headers + commit
    message and returns only the diff portion — matches what
    ``inspect_extract.fetch_patch`` returns for Gitiles, so downstream
    classifiers see consistent input regardless of host.
    """
    ref = CodeLinaroRef(host="git.codelinaro.org", project=project, sha=sha)
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=30.0, follow_redirects=True,
                              headers={"User-Agent": USER_AGENT})
    try:
        text = _fetch_patch(ref, cache_root=cache_root, client=client)
    finally:
        if own_client:
            client.close()
    if not text:
        return ""
    if not diff_only:
        return text
    # GitLab .patch separator is "\n---\n" (between commit message and diffstat).
    # The diff hunks start with "\ndiff --git ". Some patches have a diffstat
    # block between "---" and the first "diff --git" — strip it too.
    idx = text.find("\ndiff --git ")
    if idx != -1:
        return text[idx + 1:]
    parts = text.split("\n---\n", 1)
    return parts[1] if len(parts) == 2 else text


def fetch_commit(ref: CodeLinaroRef, *, cache_root: Path,
                 client: httpx.Client | None = None) -> CodeLinaroCommit | None:
    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=30.0, follow_redirects=True,
                              headers={"User-Agent": USER_AGENT})
    try:
        text = _fetch_patch(ref, cache_root=cache_root, client=client)
    finally:
        if own_client:
            client.close()
    if text is None:
        return None
    return parse_patch(ref, text)


def resolve_codelinaro_links(conn: sqlite3.Connection, *,
                              cache_root: Path = Path("data") / "manifest_cache"
                              ) -> dict[str, int]:
    """For every ``cve_reference`` whose URL points at ``git.codelinaro.org``,
    fetch the patch, parse it, and upsert a ``fix_commit`` row. Idempotent —
    only fetches CVEs that don't already have a fix_commit.
    """
    rows = conn.execute(
        """SELECT cr.cve_id, cr.url
           FROM cve_reference cr
           WHERE cr.ref_type IN ('aosp-commit','gerrit')
             AND cr.url LIKE 'https://git.codelinaro.org/%'
             AND NOT EXISTS (SELECT 1 FROM fix_commit fc
                             WHERE fc.cve_id = cr.cve_id)"""
    ).fetchall()
    if not rows:
        return {"considered": 0, "fix_commits": 0, "missing": 0}

    refs: dict[CodeLinaroRef, list[tuple[str, str]]] = {}
    for r in rows:
        gref = parse_url(r["url"])
        if gref is None:
            continue
        refs.setdefault(gref, []).append((r["cve_id"], r["url"]))

    n_fix = 0
    n_missing = 0
    with httpx.Client(timeout=30.0, follow_redirects=True,
                       headers={"User-Agent": USER_AGENT}) as client:
        for gref, cve_url_pairs in refs.items():
            commit = fetch_commit(gref, cache_root=cache_root, client=client)
            if commit is None:
                n_missing += 1
                for _cid, url in cve_url_pairs:
                    conn.execute(
                        "UPDATE cve_reference SET url_status='stale' WHERE url=?",
                        (url,),
                    )
                continue
            for cid, url in cve_url_pairs:
                conn.execute(
                    "UPDATE cve_reference SET url_status='ok' WHERE url=?",
                    (url,),
                )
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
                    insertions=commit.insertions,
                    deletions=commit.deletions,
                )
                n_fix += 1

    return {"considered": len(rows), "fix_commits": n_fix, "missing": n_missing}
