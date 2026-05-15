"""Local-clone backend for fast commit-message search.

For projects we've cloned locally (bare + ``--filter=blob:none`` partial clones),
``git log --all --grep="Bug: <id>"`` runs in single-digit seconds across ALL
branches with no rate limits. This bypasses the entire Gitiles HTTP path for
the deterministic Bug:-trailer search — the highest-value query.

Storage profile (with ``--bare --filter=blob:none``):
- ``platform/frameworks/base`` → ~1.2 GB
- ``kernel/common`` → ~3-5 GB (very busy)
- Most other projects we care about → 100-500 MB
- Total expected: ~10-15 GB across the projects we've seen confirmed fixes in.

Public API:
- ``project_to_clone_path(project)`` — map AOSP project to local dir
- ``is_cloned(project)`` — check existence
- ``clone(project)`` / ``fetch(project)`` / ``clone_or_fetch(project)``
- ``search_bug_trailer(project, bug_id)`` → list of ``GitLocalCommit``
- ``search_cve_in_message(project, cve_id)``
- ``search_speculative(project, since_date, until_date, ...)`` for keyword/date-window
"""
from __future__ import annotations

import datetime as dt
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)

CLONES_ROOT = Path("data") / "clones"
GITILES_BASE = "https://android.googlesource.com"

# Field/record separators for the parseable git log format.
_FS = "\x1f"   # field
_RS = "\x1e"   # record
_LOG_FORMAT = f"%H{_FS}%aI{_FS}%aN{_FS}%aE{_FS}%s{_FS}%B{_RS}"


@dataclass(slots=True)
class GitLocalCommit:
    project: str
    commit_hash: str
    author_date: str        # ISO 8601 with TZ offset (e.g. '2024-12-23T09:54:36-08:00')
    author_name: str
    author_email: str
    subject: str
    message: str
    bug_trailer: str | None = None
    branch: str = "*"       # we use --all; branch info available via --contains but expensive


# ---------------------------------------------------------------------------
# Path mapping + clone / fetch
# ---------------------------------------------------------------------------

def project_to_clone_path(project: str, root: Path = CLONES_ROOT) -> Path:
    """``platform/frameworks/base`` → ``data/clones/platform_frameworks_base.git``"""
    slug = project.replace("/", "_")
    return root / f"{slug}.git"


def is_cloned(project: str, root: Path = CLONES_ROOT) -> bool:
    """A clone is usable iff it has HEAD + objects/ AND at least one ref.
    A partially-failed clone (objects landed but pack-finalize/ref-write got
    interrupted) leaves zero refs — git log returns silently empty, which
    masks itself as 'no fixes found'. Reject that state."""
    p = project_to_clone_path(project, root)
    if not p.is_dir():
        return False
    if not ((p / "HEAD").exists() and (p / "objects").exists()):
        return False
    # Cheap ref count: refs/heads + refs/tags + packed-refs.
    has_loose = any((p / "refs" / "heads").rglob("*")) if (p / "refs" / "heads").exists() else False
    has_packed = (p / "packed-refs").exists() and (p / "packed-refs").stat().st_size > 0
    return has_loose or has_packed


def clone(project: str, *, root: Path = CLONES_ROOT, timeout: int = 1800) -> bool:
    """Bare partial clone. Returns True on success."""
    root.mkdir(parents=True, exist_ok=True)
    dest = project_to_clone_path(project, root)
    if dest.exists():
        log.info("clone: %s already exists at %s", project, dest)
        return True
    url = f"{GITILES_BASE}/{project}"
    cmd = ["git", "clone", "--bare", "--filter=blob:none", url, str(dest)]
    log.info("clone: %s", " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.error("clone timed out for %s after %ds", project, timeout)
        return False
    if proc.returncode != 0:
        log.error("clone failed for %s: %s", project, proc.stderr.strip()[-500:])
        # Clean up partial clone so a retry starts fresh.
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        return False
    return True


def fetch(project: str, *, root: Path = CLONES_ROOT, timeout: int = 600) -> bool:
    """Update an existing clone. Returns True on success."""
    dest = project_to_clone_path(project, root)
    if not dest.is_dir():
        return False
    cmd = ["git", "--git-dir", str(dest), "fetch", "--all", "--prune"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.error("fetch timed out for %s after %ds", project, timeout)
        return False
    if proc.returncode != 0:
        log.warning("fetch failed for %s: %s", project, proc.stderr.strip()[-500:])
        return False
    return True


def clone_or_fetch(project: str, *, root: Path = CLONES_ROOT) -> bool:
    if is_cloned(project, root):
        return fetch(project, root=root)
    return clone(project, root=root)


def disk_usage(root: Path = CLONES_ROOT) -> int:
    """Return total size (bytes) of the clones directory."""
    if not root.exists():
        return 0
    total = 0
    for p in root.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def list_clones(root: Path = CLONES_ROOT) -> list[str]:
    """Return AOSP project names that have a local clone."""
    if not root.is_dir():
        return []
    out: list[str] = []
    for p in root.iterdir():
        if p.is_dir() and p.name.endswith(".git"):
            slug = p.name[:-4]  # strip .git
            out.append(slug.replace("_", "/"))
    return sorted(out)


# ---------------------------------------------------------------------------
# Search
# ---------------------------------------------------------------------------

_BUG_TRAILER_RE = re.compile(r"^\s*Bug:\s*([\d,\s]+)\s*$", re.MULTILINE)


def search_bug_trailer(project: str, bug_id: str, *, root: Path = CLONES_ROOT
                        ) -> list[GitLocalCommit]:
    """Return all commits whose message contains ``Bug: <bug_id>`` (regex
    word-bounded so '419014146' doesn't match '4190141462')."""
    if not is_cloned(project, root):
        return []
    # Use \bBug: <id>\b as a regex pattern (git supports POSIX extended regex with -E).
    # Note: --grep matches anywhere in the message; we use the regex anchor + word
    # boundary to avoid substring collisions on numeric IDs.
    pattern = rf"^Bug:[[:space:]]+{re.escape(bug_id)}([^0-9]|$)"
    return _git_log_grep(project, pattern, root=root, extended_regex=True)


def search_cve_in_message(project: str, cve_id: str, *, root: Path = CLONES_ROOT
                           ) -> list[GitLocalCommit]:
    if not is_cloned(project, root):
        return []
    return _git_log_grep(project, re.escape(cve_id), root=root, extended_regex=False)


def search_speculative(
    project: str,
    *,
    since_date: str,                       # 'YYYY-MM-DD'
    until_date: str | None = None,
    keyword_pattern: str | None = None,    # POSIX ERE; if None, matches all in window
    max_results: int = 200,
    root: Path = CLONES_ROOT,
) -> list[GitLocalCommit]:
    """Speculative-tier search: commits in [since, until], optionally filtered
    by a subject-keyword regex. Used to feed the LLM with broader context.
    """
    if not is_cloned(project, root):
        return []
    args = [
        "git", "--git-dir", str(project_to_clone_path(project, root)),
        "log", "--all", "--no-merges",
        f"--since={since_date}",
        f"--max-count={max_results}",
        f"--format={_LOG_FORMAT}",
        "-z",
    ]
    if until_date:
        args.append(f"--until={until_date}")
    if keyword_pattern:
        args += ["-E", "--grep", keyword_pattern, "-i"]
    return _run_log(args, project)


def _git_log_grep(project: str, pattern: str, *, root: Path,
                  extended_regex: bool) -> list[GitLocalCommit]:
    args = [
        "git", "--git-dir", str(project_to_clone_path(project, root)),
        "log", "--all", "--no-merges",
        f"--format={_LOG_FORMAT}",
        "-z",
    ]
    if extended_regex:
        args.append("-E")
    args += ["--grep", pattern]
    return _run_log(args, project)


def _run_log(args: list[str], project: str, *, timeout: int = 60) -> list[GitLocalCommit]:
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.warning("git log timed out for %s after %ds", project, timeout)
        return []
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        log.warning("git log non-zero for %s: %s", project, err[-300:])
        return []
    raw = proc.stdout.decode("utf-8", errors="replace")
    return _parse_log(raw, project=project)


def _parse_log(raw: str, *, project: str) -> list[GitLocalCommit]:
    out: list[GitLocalCommit] = []
    for record in raw.split(_RS):
        record = record.strip("\n\x00 ")
        if not record:
            continue
        parts = record.split(_FS)
        if len(parts) < 6:
            continue
        sha, author_date, author_name, author_email, subject, message = parts[:6]
        bug_match = _BUG_TRAILER_RE.search(message)
        bug = None
        if bug_match:
            nums = re.findall(r"\d+", bug_match.group(1))
            if nums:
                bug = nums[0]
        out.append(GitLocalCommit(
            project=project, commit_hash=sha, author_date=author_date,
            author_name=author_name, author_email=author_email,
            subject=subject, message=message, bug_trailer=bug,
        ))
    return out
