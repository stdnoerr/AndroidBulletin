"""Deterministic per-commit summarization.

Fetches the unified diff for an AOSP commit (Gitiles ``<sha>^!?format=TEXT``,
base64-encoded), parses it, and produces a structured ``CommitSummary`` with:

- per-file added/removed line counts and hunk count
- the enclosing function/symbol name visible in each hunk header

No LLM, no heuristics about vulnerability class — that is the M4 classifier's
job. This module is intentionally cheap: deterministic regex + counters.
"""
from __future__ import annotations

import base64
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from absp.db import store
from absp.resolve.gitiles import GITILES_HOSTS, USER_AGENT, GitilesRef, parse_url

log = logging.getLogger(__name__)

PATCH_CACHE_DIR = Path("data") / "manifest_cache" / "patches"


@dataclass(slots=True)
class FileChange:
    path: str
    insertions: int = 0
    deletions: int = 0
    hunks: int = 0
    functions: list[str] = field(default_factory=list)  # names from @@-context lines, deduped


@dataclass(slots=True)
class CommitSummary:
    project: str
    commit_hash: str
    files: list[FileChange] = field(default_factory=list)

    @property
    def total_insertions(self) -> int:
        return sum(f.insertions for f in self.files)

    @property
    def total_deletions(self) -> int:
        return sum(f.deletions for f in self.files)

    @property
    def total_hunks(self) -> int:
        return sum(f.hunks for f in self.files)

    @property
    def all_functions(self) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for f in self.files:
            for fn in f.functions:
                if fn not in seen:
                    seen.add(fn)
                    out.append(fn)
        return out


# ---------------------------------------------------------------------------
# Patch fetcher
# ---------------------------------------------------------------------------

def fetch_patch(ref: GitilesRef, *, cache_root: Path = PATCH_CACHE_DIR,
                client: httpx.Client | None = None, force: bool = False) -> str:
    """Return the unified diff for ``ref`` as a string. Cached on disk."""
    if ref.host not in GITILES_HOSTS:
        raise ValueError(f"non-Gitiles host: {ref.host}")
    cache_root = cache_root / ref.host / ref.project
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_path = cache_root / f"{ref.sha}.patch"
    if cache_path.exists() and not force:
        return cache_path.read_text(errors="replace")

    own_client = client is None
    if own_client:
        client = httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT})
    try:
        url = f"https://{ref.host}/{ref.project}/+/{ref.sha}%5E%21/?format=TEXT"
        log.debug("gitiles patch GET %s", url)
        resp = client.get(url)
        resp.raise_for_status()
        raw = base64.b64decode(resp.text)
    finally:
        if own_client:
            client.close()
    text = raw.decode("utf-8", errors="replace")
    cache_path.write_text(text)
    return text


# ---------------------------------------------------------------------------
# Diff parser
# ---------------------------------------------------------------------------

_DIFF_FILE_RE   = re.compile(r"^diff --git a/(?P<a>.+?) b/(?P<b>.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@\s-(?P<old_start>\d+)(?:,(?P<old_n>\d+))?\s\+(?P<new_start>\d+)(?:,(?P<new_n>\d+))?\s@@(?P<ctx>.*)$")

# Patterns for extracting symbol-like context from "@@ ... @@ <context>".
# Strip leading qualifiers, capture the first identifier-ish token before '('.
_CTX_FUNC_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_:~]*)\s*\(")


def parse_patch(patch_text: str) -> list[FileChange]:
    files: list[FileChange] = []
    current: FileChange | None = None
    for line in patch_text.splitlines():
        m_file = _DIFF_FILE_RE.match(line)
        if m_file:
            # Use 'b' (post-image) path as the canonical path; 'a' may be /dev/null on adds.
            path = m_file["b"]
            current = FileChange(path=path)
            files.append(current)
            continue
        if current is None:
            continue
        m_hunk = _HUNK_HEADER_RE.match(line)
        if m_hunk:
            current.hunks += 1
            ctx = m_hunk["ctx"].strip()
            if ctx:
                fm = _CTX_FUNC_RE.search(ctx)
                if fm:
                    name = fm.group(1)
                    if name not in current.functions:
                        current.functions.append(name)
            continue
        if line.startswith("+") and not line.startswith("+++"):
            current.insertions += 1
        elif line.startswith("-") and not line.startswith("---"):
            current.deletions += 1
    return files


def summarize(ref: GitilesRef, *, cache_root: Path = PATCH_CACHE_DIR,
              client: httpx.Client | None = None) -> CommitSummary:
    patch = fetch_patch(ref, cache_root=cache_root, client=client)
    files = parse_patch(patch)
    return CommitSummary(project=ref.project, commit_hash=ref.sha, files=files)


# ---------------------------------------------------------------------------
# DB integration
# ---------------------------------------------------------------------------

def apply_to_db(conn: sqlite3.Connection, *, cache_root: Path = PATCH_CACHE_DIR) -> dict[str, int]:
    """For every fix_commit on a Gitiles host that lacks insertions/deletions,
    fetch + parse the patch and update the row.
    """
    cur = conn.execute(
        """SELECT fc.id, fc.cve_id, fc.project, fc.commit_hash
           FROM fix_commit fc
           WHERE fc.insertions IS NULL"""
    )
    rows = cur.fetchall()
    n_done = 0
    n_failed = 0
    with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
        for r in rows:
            # Build a GitilesRef from project+hash. Assume android.googlesource.com host
            # for now (CodeLinaro / git.codelinaro.org needs separate fetch logic; skip).
            if "/" not in r["project"]:
                continue
            ref = GitilesRef(host="android.googlesource.com", project=r["project"], sha=r["commit_hash"])
            # Skip if the commit_hash isn't likely on AOSP gitiles (codelinaro starts with same hashes
            # but won't 200 here). We probe by checking if a cached patch exists or attempting to fetch.
            try:
                summary = summarize(ref, cache_root=cache_root, client=client)
            except (httpx.HTTPError, ValueError) as e:
                log.debug("patch fetch failed for %s/%s: %s", r["project"], r["commit_hash"][:12], e)
                n_failed += 1
                continue
            conn.execute(
                """UPDATE fix_commit SET insertions = ?, deletions = ?
                   WHERE id = ?""",
                (summary.total_insertions, summary.total_deletions, r["id"]),
            )
            n_done += 1
    return {"summarized": n_done, "failed": n_failed, "considered": len(rows)}
