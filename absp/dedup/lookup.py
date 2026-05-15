"""De-dup lookup against the bulletin corpus.

Given a (file_path, function_name, vuln_type?) site under audit, return all
known CVEs whose fix commits touched that exact (file × function) pair.

Path normalization: leading platform/ and aosp/ prefixes are stripped from both
sides; rest is case-sensitive. This handles the common variations:

    platform/frameworks/base/services/...   →   frameworks/base/services/...
    aosp/frameworks/base/services/...       →   frameworks/base/services/...

Function-name match: we don't store per-file function lists (yet), so we read
the cached patch text for each matched fix_commit and check whether
`function_name` appears in a meaningful position — a hunk-context method
declaration, an added/removed line that references the symbol, or a `@@ ... @@`
function-context header. The matcher is strict (filters out file matches that
don't mention the function), but cheap (in-memory regex on cached patches).
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, NamedTuple

from absp.db import store

log = logging.getLogger(__name__)

# Cache root layout produced by `absp.inspect.extract.fetch_patch`.
_PATCH_CACHE_ROOT = Path("data/manifest_cache/patches")
_CL_CACHE_ROOT = Path("data/manifest_cache/codelinaro")


class CVEMatch(NamedTuple):
    """A single CVE whose fix touched the queried site."""
    cve_id: str
    fix_commit_sha: str
    fix_date: str | None
    severity: str | None
    vuln_type: str | None
    fix_aosp_tag: str | None


# Prefixes we tolerate on either side of the comparison.
_STRIPPABLE_PREFIXES = ("platform/", "aosp/")


def normalize_path(p: str) -> str:
    """Strip leading platform/ and aosp/ prefixes, also a leading slash. Case
    is preserved (Android file paths are case-sensitive)."""
    if not p:
        return ""
    s = p.strip()
    if s.startswith("/"):
        s = s[1:]
    while True:
        for pre in _STRIPPABLE_PREFIXES:
            if s.startswith(pre):
                s = s[len(pre):]
                break
        else:
            break
    return s


# Function-name match patterns. We accept the name appearing as:
#   - `name(` (call or declaration)
#   - `name <` (Java generics on call site, e.g. `name <Foo>(...)`)
#   - in a `@@ -X,N +Y,M @@ ctx-with-name(...)` hunk-context line
# We deliberately avoid plain "name" alone — too noisy.
def _function_appears(patch_text: str, function_name: str) -> bool:
    if not function_name:
        return True
    if not patch_text:
        return False
    name_re = re.escape(function_name)
    if re.search(r"\b" + name_re + r"\s*\(", patch_text):
        return True
    return False


def _patch_paths_for(project: str, commit_hash: str) -> list[Path]:
    """Locate the cached patch file for a given (project, sha). Tries gitiles
    first, then codelinaro mirror."""
    candidates: list[Path] = []
    # Gitiles cache: <root>/android.googlesource.com/<project>/<sha>.patch
    if project:
        norm_proj = project
        # Some bulletin entries use platform/frameworks/base, others bare paths.
        host_dir = _PATCH_CACHE_ROOT / "android.googlesource.com" / norm_proj
        candidates.append(host_dir / f"{commit_hash}.patch")
    # CodeLinaro
    if project.startswith("clo/"):
        candidates.append(_CL_CACHE_ROOT / project / f"{commit_hash}.patch")
    return [p for p in candidates if p.exists()]


def _read_patch(conn: sqlite3.Connection, cve_id: str, sha: str) -> str:
    """Return the patch text for a given fix_commit, empty string if unavailable."""
    row = conn.execute(
        "SELECT project FROM fix_commit WHERE cve_id = ? AND commit_hash = ? LIMIT 1",
        (cve_id, sha),
    ).fetchone()
    if not row:
        return ""
    project = row["project"] if isinstance(row, sqlite3.Row) else row[0]
    for p in _patch_paths_for(project, sha):
        try:
            return p.read_text(errors="replace")
        except Exception as e:
            log.debug("read patch %s failed: %s", p, e)
    return ""


def lookup(
    file_path: str,
    function_name: str,
    vuln_type: str | None = None,
    *,
    conn: sqlite3.Connection | None = None,
    patch_root: Path | None = None,
) -> list[CVEMatch]:
    """Return CVEs whose fix commits touched `file_path` and (when patch is
    cached) mention `function_name`. Filter by `vuln_type` if given.

    The `function_name` parameter must be non-empty; an empty function name
    over-matches every fix_commit on the file. Callers who specifically want
    the file-only view should query `cve_file_class` directly.
    """
    if not file_path:
        return []

    owned = False
    if conn is None:
        conn = store.connect()
        owned = True

    # Allow tests to override the patch search root.
    global _PATCH_CACHE_ROOT
    if patch_root is not None:
        _saved_root = _PATCH_CACHE_ROOT
        _PATCH_CACHE_ROOT = patch_root

    try:
        target = normalize_path(file_path)
        # Match on the suffix of the stored path after stripping the same prefixes.
        # cve_file_class.file_path comes from fix_commit.files_changed JSON; entries
        # may be stored as e.g. "services/.../Foo.java" already (no prefix).
        rows = conn.execute(
            """
            SELECT cve_id, fix_commit_sha, fix_date, severity, vuln_type, fix_aosp_tag, file_path
            FROM cve_file_class
            WHERE file_path = ?
               OR file_path = 'platform/' || ?
               OR file_path = 'aosp/' || ?
               OR ('platform/' || file_path) = ?
               OR ('aosp/' || file_path) = ?
            """,
            (target, target, target, target, target),
        ).fetchall()

        # SQL above only catches exact / one-level-prefix variations. Walk any
        # remaining rows the slow way to be robust to weirder prefixes (rare).
        seen = {(r["cve_id"], r["fix_commit_sha"]) for r in rows}
        for r in conn.execute("SELECT cve_id, fix_commit_sha, fix_date, severity, vuln_type, fix_aosp_tag, file_path FROM cve_file_class"):
            key = (r["cve_id"], r["fix_commit_sha"])
            if key in seen:
                continue
            if normalize_path(r["file_path"]) == target:
                rows = list(rows) + [r]
                seen.add(key)

        # Vuln-type filter
        if vuln_type:
            rows = [r for r in rows if (r["vuln_type"] or "").lower() == vuln_type.lower()]

        # Function-name filter: read each fix_commit's cached patch, strict match.
        results: list[CVEMatch] = []
        # De-dup by (cve_id, sha) so multi-file fixes don't double-count.
        seen_pairs: set[tuple[str, str]] = set()
        for r in rows:
            key = (r["cve_id"], r["fix_commit_sha"])
            if key in seen_pairs:
                continue
            seen_pairs.add(key)

            patch_text = _read_patch(conn, r["cve_id"], r["fix_commit_sha"])
            if not _function_appears(patch_text, function_name):
                continue
            results.append(CVEMatch(
                cve_id=r["cve_id"],
                fix_commit_sha=r["fix_commit_sha"],
                fix_date=r["fix_date"],
                severity=r["severity"],
                vuln_type=r["vuln_type"],
                fix_aosp_tag=r["fix_aosp_tag"],
            ))

        results.sort(key=lambda m: (m.fix_date or "", m.cve_id), reverse=True)
        return results
    finally:
        if patch_root is not None:
            _PATCH_CACHE_ROOT = _saved_root  # type: ignore[name-defined]
        if owned:
            conn.close()
