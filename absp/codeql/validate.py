"""Validate Q1..Q6 against the calibration + held-out CVE corpus.

Protocol (PR4 revision):
  - Read scripts/codeql_litmus.yml (held_out: bool tags split corpora).
  - For each CVE: git archive the project at parent_sha + fix_sha into
    temp source roots, build small per-project CodeQL DBs (cheap), and
    run the relevant Qn against each.
  - Pre-fix DB MUST produce a result at sink_file (recall).
  - Post-fix DB MUST produce zero results at sink_file (clean).
  - Held-out acceptance: 100 % recall + 100 % clean (the over-fit gate).

Validation-mode wildcard:
  The production catalog narrows queries to (file, line) tuples from the
  current AOSP tag. Pre-fix DBs have different line numbers, so the
  catalog filter would drop every match. To get real validation signal
  we temporarily inject a `*`, 0 wildcard tuple per sink type into a
  scratch data-extension YAML. Sinks.qll::isCatalogRowOfType recognises
  the wildcard and falls back to AST-shape matching for that type.

Output: markdown report at data/query_validation_<ts>.md.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from absp.codeql import (
    DB_ROOT, EXTENSIONS_DIR, PACK_DIR, QUERY_IDS,
)
from absp.codeql.run import _QUERY_FILES, parse_sarif

log = logging.getLogger(__name__)

DEFAULT_MANIFEST = Path("scripts") / "codeql_litmus.yml"
DEFAULT_REPORT_DIR = Path("data")
CLONES_ROOT = Path("data") / "clones"
SCRATCH_DIR = Path("data") / "calibration_scratch"

# Dedicated dir for the per-CVE pre.db cache. Kept separate from the
# SARIF cache so the user can `rm -rf` it whenever the calibration
# manifest changes invalidate every pre.db at once (e.g. a parent_sha
# revision). Each entry is ~1.3 GB so the cache costs disk; rebuild is
# ~25 min so the trade-off is favourable for iteration loops.
PRE_DB_CACHE_DIR = SCRATCH_DIR / "pre_db_cache"


def _cached_sarif_path(cve_id: str, query_id: str, phase: str) -> Path:
    """Per-(cve, query, phase) SARIF cache. validate_one writes here at
    the end of every run; on a subsequent run with the same key the
    cache short-circuits the analyze pass."""
    return SCRATCH_DIR / f"sarif_{cve_id}_{phase}_{query_id}.sarif"


def _cached_pre_db_path(cve_id: str) -> Path:
    """Per-CVE pre.db cache. Only the pre-fix DB is cached — post-fix
    uses either the shared production DB or a per-CVE rebuild. Pre-fix
    must be per-CVE because parent_sha is unique to the bug.

    Stored under `PRE_DB_CACHE_DIR` (separate from SARIFs) so a single
    `rm -rf data/calibration_scratch/pre_db_cache/` clears every cached
    pre.db without disturbing the SARIF caches.
    """
    return PRE_DB_CACHE_DIR / f"db_{cve_id}_pre"


def _persist_pre_db_to_cache(workspace_pre_db: Path, cve_id: str) -> None:
    """Copy a freshly-built `workspace_pre_db` into the per-CVE pre.db
    cache. Idempotent: skips if the cache already holds a complete DB
    (codeql-database.yml present). Logs but does not raise on errors —
    a failed cache write must not poison the validate run itself.

    Why copy and not move: `workspace_pre_db` typically lives in /tmp
    (tmpfs) and the cache lives on disk, so `os.rename` would EXDEV
    fail anyway. `shutil.copytree` handles the cross-FS path.
    """
    cache_path = _cached_pre_db_path(cve_id)
    if (cache_path / "codeql-database.yml").exists():
        return  # already cached
    PRE_DB_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        # Use a temp name first then rename to make the cache hit
        # idempotent in the face of an interrupted copy.
        tmp = cache_path.with_suffix(".tmp")
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
        # symlinks=True preserves CodeQL's internal symlinks (under
        # `trap/java/`) as symlinks instead of dereferencing them.
        # ignore_dangling_symlinks=True swallows the OSError when a
        # symlink points to a non-existent target — codeql sometimes
        # leaves these in finalized DBs and they're cosmetic.
        shutil.copytree(workspace_pre_db, tmp,
                        symlinks=True, ignore_dangling_symlinks=True)
        os.replace(tmp, cache_path)
        log.info("cached pre.db for %s at %s", cve_id, cache_path)
    except OSError as e:
        log.warning("pre.db cache write failed for %s: %s", cve_id, e)

# Wildcard YAML lives inside extensions/ so the qlpack picks it up via the
# dataExtensions glob. Removed after every validate run; presence during
# production runs would weaken catalog narrowing, hence the cleanup.
WILDCARD_YAML = EXTENSIONS_DIR / "validation_wildcard.model.yml"


# ---------------------------------------------------------------------------
# Manifest model
# ---------------------------------------------------------------------------

@dataclass
class CalibrationCVE:
    cve: str
    project: str
    fix_sha: str
    parent_sha: str
    sink_file: str
    sink_line: int
    held_out: bool = False
    gate_added: str = ""
    variant: str = ""


@dataclass
class CVEValidationResult:
    cve: str
    query_id: str
    pre_fix_hits: int
    pre_fix_hit_at_sink: bool
    post_fix_hits: int
    post_fix_hit_at_sink: bool
    held_out: bool = False
    error: str | None = None
    # PR 4.6.1 — per-path acceptance. Populated for path-problem queries
    # (currently CT1). Each tuple is (entry_signature, sink_line).
    # `pre_only_paths_at_sink` non-empty == at least one ungated path
    # closed by the fix, which is the strict per-path verdict.
    pre_paths_at_sink: frozenset[tuple[str, int]] = field(default_factory=frozenset)
    post_paths_at_sink: frozenset[tuple[str, int]] = field(default_factory=frozenset)
    pre_only_paths_at_sink: frozenset[tuple[str, int]] = field(default_factory=frozenset)


def _load_manifest(path: Path) -> dict[str, list[CalibrationCVE]]:
    if not path.exists():
        log.warning("no calibration manifest at %s", path)
        return {qid: [] for qid in QUERY_IDS}
    data = yaml.safe_load(path.read_text())
    out: dict[str, list[CalibrationCVE]] = {qid: [] for qid in QUERY_IDS}
    for qid, entries in (data.get("queries") or {}).items():
        if qid not in QUERY_IDS:
            log.warning("manifest references unknown query %s; skipping", qid)
            continue
        for e in entries or []:
            out[qid].append(CalibrationCVE(
                cve=e["cve"],
                project=e["project"],
                fix_sha=e["fix_sha"],
                parent_sha=e["parent_sha"],
                sink_file=e["sink_file"],
                sink_line=int(e.get("sink_line", 0) or 0),
                held_out=bool(e.get("held_out", False)),
                gate_added=e.get("gate_added", ""),
                variant=e.get("variant", ""),
            ))
    return out


def _select_corpus(
    manifest: dict[str, list[CalibrationCVE]],
    corpus: str,
) -> dict[str, list[CalibrationCVE]]:
    """corpus ∈ {calibration, heldout, all} — partition the manifest."""
    if corpus == "all":
        return manifest
    want_held_out = corpus == "heldout"
    return {
        qid: [c for c in cs if c.held_out == want_held_out]
        for qid, cs in manifest.items()
    }


# ---------------------------------------------------------------------------
# git archive + per-project DB build
# ---------------------------------------------------------------------------

# The production tag whose DB at data/codeql/<tag>/ doubles as the
# "fix-applied reference" for any calibration CVE whose fix is already
# an ancestor of the tag. Per the 2026-05-19 maintainer suggestion this
# halves DB-build cost for the common case: pre-fix DBs are unique per
# CVE (the bug only exists in that one parent state), but post-fix is
# the same state for every CVE whose fix has landed by the production
# tag, so we reuse the production DB instead of re-extracting per CVE.
#
# Override per-call with `validate_one(..., production_tag=...)`.
PRODUCTION_TAG = "android-16.0.0_r4"

# Only this project is fully extracted into the production DB by the
# current data/aosp/ layout. CVEs in other projects (e.g.
# packages/providers/MediaProvider) fall back to per-CVE post-fix
# builds; extending the production DB to cover more projects would
# extend this list.
PRODUCTION_DB_PROJECTS = ("platform/frameworks/base",)


def _project_clone_path(project: str) -> Path:
    return CLONES_ROOT / (project.replace("/", "_") + ".git")


def _git_env() -> dict[str, str]:
    """Env for git subprocess calls used by the helpers below. Disables
    promisor lazy-fetch so a typo'd or otherwise-missing SHA fails
    in milliseconds instead of triggering a 50-second HTTP fetch
    against an AOSP partial-clone remote."""
    env = os.environ.copy()
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def _project_tag_sha(project: str, tag: str) -> str | None:
    """Resolve `tag` to a full SHA in `project`'s local clone, or None
    when the clone or the tag is missing."""
    clone = _project_clone_path(project)
    if not clone.exists():
        return None
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "rev-parse", tag],
        env=_git_env(),
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def _sha_exists_in_clone(project: str, sha: str) -> bool:
    """Fast O(1) existence check. `git cat-file -e <sha>` resolves the
    object in the pack index (returncode 0) or fails immediately
    (returncode 1). `GIT_NO_LAZY_FETCH=1` is required because AOSP
    clones are typically partial-clone promisors; without it, a
    missing SHA triggers a 50-second HTTP fetch."""
    clone = _project_clone_path(project)
    if not clone.exists():
        return False
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "cat-file", "-e", sha],
        env=_git_env(),
        capture_output=True, check=False,
    )
    return proc.returncode == 0


def _fix_is_ancestor_of(project: str, fix_sha: str, ref_sha: str) -> bool:
    """True iff `fix_sha` is reachable from `ref_sha` — i.e. the fix
    has already been merged at `ref_sha`. Both SHAs are pre-checked
    with `cat-file -e` so a typo'd SHA short-circuits in <10 ms."""
    if not _sha_exists_in_clone(project, fix_sha):
        return False
    if not _sha_exists_in_clone(project, ref_sha):
        return False
    clone = _project_clone_path(project)
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "merge-base", "--is-ancestor",
         fix_sha, ref_sha],
        env=_git_env(),
        capture_output=True, check=False,
    )
    return proc.returncode == 0


def _commit_author_date(project: str, sha: str) -> dt.datetime | None:
    """Return the ISO-8601 author-date of `sha`, or None if unresolvable.

    Author-date (not commit-date) is what we want for cherry-pick
    detection: cherry-picked AOSP security patches keep the original
    author-date but get a fresh commit-date when re-applied on the
    release branch.
    """
    if not _sha_exists_in_clone(project, sha):
        return None
    clone = _project_clone_path(project)
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "log", "-1", "--format=%aI", sha],
        env=_git_env(),
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        return None
    s = proc.stdout.strip()
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s)
    except ValueError:
        return None


# Default cherry-pick acceptance margin. AOSP's bulletin cadence is
# monthly, so a 30-day window is comfortably wider than the realistic
# embargo-to-cherry-pick lag.
CHERRY_PICK_MARGIN_DAYS = 30


def _fix_in_tree_at(project: str, fix_sha: str, tag: str,
                    *, margin_days: int = CHERRY_PICK_MARGIN_DAYS) -> bool:
    """True iff `fix_sha`'s semantic change is already in the tree at
    `tag`. Two routes:
      1. Strict ancestry: `fix_sha` is a direct ancestor of `tag`'s SHA.
      2. Cherry-pick heuristic: `fix_sha`'s author-date precedes
         `tag`'s author-date by at least `margin_days`.

    AOSP security fixes commonly land on a security branch then get
    cherry-picked into release tags with a *different* commit SHA but
    the same author-date, so strict ancestry alone misses them.
    """
    tag_sha = _project_tag_sha(project, tag)
    if tag_sha is None:
        return False
    if _fix_is_ancestor_of(project, fix_sha, tag_sha):
        return True
    fix_date = _commit_author_date(project, fix_sha)
    tag_date = _commit_author_date(project, tag_sha)
    if fix_date is None or tag_date is None:
        return False
    return (tag_date - fix_date).days >= margin_days


def _shared_post_db_for(
    cve: "CalibrationCVE",
    production_tag: str = PRODUCTION_TAG,
) -> Path | None:
    """Return the production DB path if it can substitute for `cve`'s
    per-CVE post-fix DB, else None.

    Substitution is safe when:
      - the CVE's project is covered by the production DB layout, AND
      - the production DB exists locally, AND
      - the CVE's fix is in the tree at `production_tag` (either as a
        direct ancestor or via the author-date cherry-pick heuristic).

    When None is returned, `validate_one` falls back to the historical
    per-CVE checkout+build path.
    """
    if cve.project not in PRODUCTION_DB_PROJECTS:
        return None
    db_path = DB_ROOT / production_tag
    if not db_path.exists():
        return None
    if not _fix_in_tree_at(cve.project, cve.fix_sha, production_tag):
        return None
    return db_path


def _checkout_into(project: str, sha: str, dest: Path) -> bool:
    """git archive the project at SHA into dest. Returns False if the SHA
    isn't reachable in the local clone."""
    clone = _project_clone_path(project)
    if not clone.exists():
        log.error("clone missing for %s — run `absp clones manifest-sync`", project)
        return False
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", f"--git-dir={clone}", "archive", sha],
        capture_output=True, check=False,
    )
    if archive.returncode != 0:
        log.warning("git archive %s@%s failed: %s",
                    project, sha[:12],
                    archive.stderr.decode(errors="replace")[-200:])
        return False
    extract = subprocess.run(
        ["tar", "-x", "-C", str(dest)],
        input=archive.stdout, capture_output=True, check=False,
    )
    return extract.returncode == 0


def _build_db(source_root: Path, dest: Path,
              jdk_path: Path | None = None) -> bool:
    """Tiny per-project DB. No autobuild, no Maven.

    Parallelism + RAM are configurable via env vars:
      ABSP_CODEQL_THREADS   default 0 ("one thread per core")
      ABSP_CODEQL_RAM_MB    default 8192 (8 GB)
    The Java NoBuild extractor itself is largely single-threaded, but
    `--threads`/`--ram` still benefits the TRAP-import finalisation
    step (10-20% on typical AOSP per-project DBs).
    """
    from absp.codeql.build import _resolve_jdk, _codeql_bin
    env = os.environ.copy()
    jdk = jdk_path or _resolve_jdk()
    if jdk is not None:
        env["JAVA_HOME"] = str(jdk)
        env["PATH"] = f"{jdk / 'bin'}:{env.get('PATH','')}"
    flag = "-Djava.net.preferIPv4Stack=true"
    if flag not in env.get("JAVA_TOOL_OPTIONS", ""):
        env["JAVA_TOOL_OPTIONS"] = (env.get("JAVA_TOOL_OPTIONS", "")
                                    + " " + flag).strip()
    threads = os.environ.get("ABSP_CODEQL_THREADS", "0")
    ram_mb = os.environ.get("ABSP_CODEQL_RAM_MB", "8192")
    cmd = [
        _codeql_bin(), "database", "create", str(dest),
        "--language=java", "--build-mode=none",
        f"--source-root={source_root}",
        f"--threads={threads}",
        f"--ram={ram_mb}",
        "--overwrite",
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True,
                              timeout=2400)
    except subprocess.TimeoutExpired as e:
        log.warning("DB build %s timed out after %ds", dest.name, e.timeout)
        return False
    if proc.returncode != 0:
        log.warning("DB build %s exit=%d: %s",
                    dest.name, proc.returncode, proc.stderr[-500:])
        return False
    return True


# ---------------------------------------------------------------------------
# Validation-mode wildcard injection
# ---------------------------------------------------------------------------

_WILDCARD_SINK_TYPES = (
    "new_File", "path_resolve", "paths_get",
    "file_input_stream", "parcel_fd_open",
    "content_provider_open_file", "binder_stub_reaches_sink",
)

_WILDCARD_STATE_MUT_SINK_TYPES = (
    "appops_set_mode", "settings_put", "package_state_write",
    "notification_policy_write", "device_policy_write",
    "runtime_perm_write",
)

_WILDCARD_CONTROL_TRANSFER_SINK_TYPES = (
    "input_transfer", "input_injection", "activity_start",
    "pending_intent_override", "process_kill", "user_switch",
    "broadcast_as_user",
)


def _write_wildcard_yaml() -> None:
    """Add wildcard catalog rows so Q1..Q6, SM1, and CT1 fall back to
    AST-shape match. Sinks.qll::isCatalogRowOfType,
    StateMutationSinks.qll::isStateMutationCatalogRow, and
    ControlTransferSinks.qll::isControlTransferCatalogRow all recognise
    the file="*", lineno=0 wildcard tuple."""
    payload = {
        "extensions": [
            {
                "addsTo": {"pack": "absp/codeql", "extensible": "catalogSink"},
                "data": [
                    ["*", 0, t, "", "", "high"]
                    for t in _WILDCARD_SINK_TYPES
                ],
            },
            {
                "addsTo": {"pack": "absp/codeql",
                           "extensible": "stateMutationSink"},
                "data": [
                    ["*", 0, t, "", "", "high"]
                    for t in _WILDCARD_STATE_MUT_SINK_TYPES
                ],
            },
            {
                "addsTo": {"pack": "absp/codeql",
                           "extensible": "controlTransferSink"},
                "data": [
                    ["*", 0, t, "", "", "high"]
                    for t in _WILDCARD_CONTROL_TRANSFER_SINK_TYPES
                ],
            },
        ],
    }
    WILDCARD_YAML.parent.mkdir(parents=True, exist_ok=True)
    WILDCARD_YAML.write_text(
        "# AUTO-GENERATED by `absp codeql validate`.\n"
        "# Wildcard rows that disable (file, line) narrowing for the listed\n"
        "# sink types — Q1..Q6/SM1 fall back to AST-shape matching, which is\n"
        "# what we need against pre-fix DBs whose line numbers don't match\n"
        "# the production catalog. Removed after every validate run.\n"
        + yaml.safe_dump(payload, sort_keys=False)
    )


def _remove_wildcard_yaml() -> None:
    if WILDCARD_YAML.exists():
        WILDCARD_YAML.unlink()


# ---------------------------------------------------------------------------
# Per-CVE validation
# ---------------------------------------------------------------------------

def _run_query_on_db(db_path: Path, query_id: str,
                     sarif_out: Path) -> tuple[int, list[Path]]:
    """Run one Qn against a DB, return (raw SARIF count, list of per-file
    SARIF paths).

    `_QUERY_FILES[qid]` is a `list[Path]` since the Q1/Q6 split — run each
    .ql in a separate analyze invocation. For multi-file queries we emit
    `<sarif_out_stem>_part<i>.sarif`; the caller iterates over the
    returned paths to aggregate hits."""
    from absp.codeql.run import _codeql_bin
    ql_files = _QUERY_FILES[query_id]
    sarif_out.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    paths: list[Path] = []
    for idx, ql_file in enumerate(ql_files):
        if len(ql_files) == 1:
            per_file = sarif_out
        else:
            per_file = sarif_out.with_name(f"{sarif_out.stem}_part{idx}.sarif")
        cmd = [
            _codeql_bin(), "database", "analyze", str(db_path),
            str(ql_file),
            "--format=sarif-latest",
            "--output", str(per_file),
            "--rerun",
            f"--threads={os.environ.get('ABSP_CODEQL_THREADS', '0')}",
            f"--ram={os.environ.get('ABSP_CODEQL_RAM_MB', '8192')}",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=1800)
        except subprocess.TimeoutExpired as e:
            log.warning("analyze %s/%s on %s timed out after %ds",
                        query_id, ql_file.name, db_path.name, e.timeout)
            continue
        if proc.returncode != 0:
            log.warning("analyze %s/%s on %s exit=%d: %s",
                        query_id, ql_file.name, db_path.name, proc.returncode,
                        proc.stderr[-300:])
        if per_file.exists():
            total += len(parse_sarif(per_file, query_id))
            paths.append(per_file)
    return total, paths


def _hit_at_sink_file(sarif_paths: list[Path], query_id: str,
                      sink_file: str, sink_line: int) -> bool:
    """True if any SARIF in `sarif_paths` has a finding whose path
    endswith sink_file. Falls back to file-only when sink_line=0
    (litmus marks TBD); otherwise also requires line ±5.

    `parse_sarif` handles missing/unreadable paths gracefully (returns
    empty list), so callers can pass in paths from a workspace that no
    longer exists without explicit existence checks here."""
    for sarif_path in sarif_paths:
        for f in parse_sarif(sarif_path, query_id):
            if not f.file.endswith(sink_file):
                continue
            if sink_line <= 0:
                return True
            if abs(f.line - sink_line) <= 5:
                return True
    return False


# PR 4.6.1 path-level acceptance. A path-problem SARIF has one result
# per (entry, sink) pair; the entry method is the first node of the
# result's first codeFlow.threadFlows.locations sequence. We extract
# (entry_signature, sink_line) tuples per sink_file so the validate
# diff can identify a pre-only path even when totals are equal.

_PATH_ENTRY_FROM_MSG = re.compile(r"from ([A-Za-z0-9_$.]+::[A-Za-z0-9_<>]+)")


def _paths_at_sink_file(sarif_paths: list[Path], sink_file: str,
                        sink_line: int) -> set[tuple[str, int]]:
    """Return the set of (entry_signature, sink_line) tuples whose sink
    location's URI endswith `sink_file` and lies within ±5 lines of
    `sink_line` (when sink_line > 0, else file-only).

    `entry_signature` is derived from the CT1 message text
    (`from <Class>::<method>`); this is stable across pre/post DBs even
    when line numbers shift. For SARIFs that pre-date PR 4.6.1 (no
    codeFlows / no entry in message), the entry is the literal string
    `"<unknown-entry>"` — those callers should use `_hit_at_sink_file`
    instead.
    """
    import json
    out: set[tuple[str, int]] = set()
    for sarif_path in sarif_paths:
        if not sarif_path.exists():
            continue
        try:
            doc = json.loads(sarif_path.read_text())
        except Exception:
            continue
        for run in doc.get("runs", []):
            for result in run.get("results") or []:
                msg = (result.get("message") or {}).get("text", "")
                entry_match = _PATH_ENTRY_FROM_MSG.search(msg)
                entry = entry_match.group(1) if entry_match else "<unknown-entry>"
                primary = (result.get("locations") or [{}])[0]
                phys = primary.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri", "")
                region = phys.get("region") or {}
                line = int(region.get("startLine", 0))
                if not uri.endswith(sink_file):
                    continue
                if sink_line > 0 and abs(line - sink_line) > 5:
                    continue
                out.add((entry, line))
    return out


def _pre_only_paths(pre_paths: list[Path], post_paths: list[Path],
                    sink_file: str, sink_line: int
                    ) -> tuple[set[tuple[str, int]],
                               set[tuple[str, int]],
                               set[tuple[str, int]]]:
    """Compute the per-(entry, sink) diff at `sink_file`. Returns
    `(pre_at_sink, post_at_sink, pre_only)`. `pre_only` is the set
    of paths that fire pre-fix but NOT post-fix; non-empty means at
    least one ungated chain was closed by the fix.

    The line equality between pre and post uses ±5 already baked into
    `_paths_at_sink_file`, so a path that moved a few lines doesn't
    falsely register as 'closed'.
    """
    pre_set = _paths_at_sink_file(pre_paths, sink_file, sink_line)
    post_set = _paths_at_sink_file(post_paths, sink_file, sink_line)
    # For diff, compare on entry only (line numbers drift between
    # parent_sha and the production tag, which would make them never
    # match even when the path is semantically the same).
    post_entries = {e for (e, _) in post_set}
    pre_only = {(e, ln) for (e, ln) in pre_set if e not in post_entries}
    return pre_set, post_set, pre_only


def validate_one(
    cve: CalibrationCVE,
    query_id: str,
    *,
    workspace: Path | None = None,
    keep_workspace: bool = False,
    production_tag: str = PRODUCTION_TAG,
) -> CVEValidationResult:
    """Build pre-fix DB scoped to one project, optionally reuse the
    production DB as the post-fix reference, run Qn against each, and
    classify.

    Pre-fix is always per-CVE — the parent_sha state is unique to the
    bug. Post-fix may reuse `data/codeql/<production_tag>/` when the
    fix has already been merged at that tag (see `_shared_post_db_for`);
    that halves DB-build time for the common case.

    Cache layers (skip work that's already done):
      - Per-phase SARIF cache at `data/calibration_scratch/`. If both
        pre and post SARIFs are cached, the entire CVE is skipped and
        the result is reconstructed from the cached findings.
      - Per-CVE pre.db cache at `data/calibration_scratch/db_<cve>_pre/`.
        If present, the pre-fix checkout + extraction step is skipped.
    """
    workspace = workspace or Path(tempfile.mkdtemp(prefix=f"absp-cqval-{cve.cve}-"))
    workspace_pre_sarif = workspace / f"pre_{query_id}.sarif"
    workspace_post_sarif = workspace / f"post_{query_id}.sarif"

    cache_pre_sarif = _cached_sarif_path(cve.cve, query_id, "pre")
    cache_post_sarif = _cached_sarif_path(cve.cve, query_id, "post")

    # ---- Pre-fix side ----
    if cache_pre_sarif.exists():
        log.info("CVE %s: reusing cached pre SARIF at %s",
                 cve.cve, cache_pre_sarif)
        pre_paths = [cache_pre_sarif]
        pre_n = len(parse_sarif(cache_pre_sarif, query_id))
    else:
        cached_pre_db = _cached_pre_db_path(cve.cve)
        if (cached_pre_db / "codeql-database.yml").exists():
            log.info("CVE %s: reusing cached pre.db at %s",
                     cve.cve, cached_pre_db)
            pre_db: Path = cached_pre_db
        else:
            pre_root = workspace / "pre"
            pre_db = workspace / "pre.db"
            if not _checkout_into(cve.project, cve.parent_sha, pre_root):
                return CVEValidationResult(
                    cve=cve.cve, query_id=query_id, held_out=cve.held_out,
                    pre_fix_hits=-1, pre_fix_hit_at_sink=False,
                    post_fix_hits=-1, post_fix_hit_at_sink=False,
                    error="checkout parent_sha failed",
                )
            if not _build_db(pre_root, pre_db):
                return CVEValidationResult(
                    cve=cve.cve, query_id=query_id, held_out=cve.held_out,
                    pre_fix_hits=-1, pre_fix_hit_at_sink=False,
                    post_fix_hits=-1, post_fix_hit_at_sink=False,
                    error="pre-fix DB build failed",
                )
            # Promote the freshly-built pre.db to the cache so the next
            # iteration (manifest tweak, query rewrite, etc.) skips this
            # ~25-min rebuild. Best-effort; failure is logged-not-raised.
            _persist_pre_db_to_cache(pre_db, cve.cve)
        pre_n, pre_paths = _run_query_on_db(pre_db, query_id, workspace_pre_sarif)

    # ---- Post-fix side ----
    if cache_post_sarif.exists():
        log.info("CVE %s: reusing cached post SARIF at %s",
                 cve.cve, cache_post_sarif)
        post_paths = [cache_post_sarif]
        post_n = len(parse_sarif(cache_post_sarif, query_id))
    else:
        # Prefer the shared production DB so we skip the 25-35-min
        # full-source re-extraction at fix_sha.
        shared_post = _shared_post_db_for(cve, production_tag=production_tag)
        if shared_post is not None:
            log.info("CVE %s: reusing production DB at %s as post-fix reference",
                     cve.cve, shared_post)
            post_db: Path = shared_post
        else:
            log.info("CVE %s: production DB not applicable, falling back to "
                     "per-CVE post.db build", cve.cve)
            post_root = workspace / "post"
            post_db = workspace / "post.db"
            if not _checkout_into(cve.project, cve.fix_sha, post_root):
                return CVEValidationResult(
                    cve=cve.cve, query_id=query_id, held_out=cve.held_out,
                    pre_fix_hits=-1, pre_fix_hit_at_sink=False,
                    post_fix_hits=-1, post_fix_hit_at_sink=False,
                    error="checkout fix_sha failed",
                )
            if not _build_db(post_root, post_db):
                return CVEValidationResult(
                    cve=cve.cve, query_id=query_id, held_out=cve.held_out,
                    pre_fix_hits=-1, pre_fix_hit_at_sink=False,
                    post_fix_hits=-1, post_fix_hit_at_sink=False,
                    error="post-fix DB build failed",
                )
        post_n, post_paths = _run_query_on_db(post_db, query_id, workspace_post_sarif)
    pre_hit = _hit_at_sink_file(pre_paths, query_id, cve.sink_file, cve.sink_line)
    post_hit = _hit_at_sink_file(post_paths, query_id, cve.sink_file, cve.sink_line)

    # PR 4.6.1 path-level acceptance. Returns empty sets for
    # @kind problem queries (no codeFlows / no `from X::Y` in message);
    # populated for path-problem queries like the post-4.6.1 CT1.
    pre_set, post_set, pre_only = _pre_only_paths(
        pre_paths, post_paths, cve.sink_file, cve.sink_line
    )

    # Persist SARIFs out of the workspace before cleanup. The persist
    # location is the same as the cache location, so on a subsequent
    # validate run the same (cve, query, phase) tuple short-circuits.
    # Skip the copy when the source already IS the cache file (cache
    # hit branch above — copying file-onto-itself is a footgun).
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    for src, dst in (
        (workspace_pre_sarif, cache_pre_sarif),
        (workspace_post_sarif, cache_post_sarif),
    ):
        if not src.exists():
            continue
        try:
            shutil.copyfile(src, dst)
        except OSError as e:
            log.debug("sarif persist failed for %s: %s", src, e)

    if not keep_workspace:
        try:
            shutil.rmtree(workspace, ignore_errors=True)
        except OSError:
            pass

    return CVEValidationResult(
        cve=cve.cve, query_id=query_id, held_out=cve.held_out,
        pre_fix_hits=pre_n, pre_fix_hit_at_sink=pre_hit,
        post_fix_hits=post_n, post_fix_hit_at_sink=post_hit,
        pre_paths_at_sink=frozenset(pre_set),
        post_paths_at_sink=frozenset(post_set),
        pre_only_paths_at_sink=frozenset(pre_only),
    )


def validate_all(
    manifest_path: Path = DEFAULT_MANIFEST,
    *,
    corpus: str = "calibration",
    queries: list[str] | None = None,
    out_dir: Path = DEFAULT_REPORT_DIR,
) -> Path:
    """Run the full validation cycle. corpus ∈ {calibration, heldout, all}."""
    if corpus not in ("calibration", "heldout", "all"):
        raise ValueError(f"unknown corpus {corpus!r}")
    manifest = _select_corpus(_load_manifest(manifest_path), corpus)
    queries = queries or list(QUERY_IDS)
    results: dict[str, list[CVEValidationResult]] = {}

    _write_wildcard_yaml()
    try:
        for qid in queries:
            results[qid] = []
            entries = manifest.get(qid, [])
            for cve in entries:
                log.info("validate %s for %s (held_out=%s)",
                         cve.cve, qid, cve.held_out)
                try:
                    res = validate_one(cve, qid)
                except Exception as e:
                    log.exception("validate_one crashed on %s/%s: %s",
                                  cve.cve, qid, e)
                    res = CVEValidationResult(
                        cve=cve.cve, query_id=qid, held_out=cve.held_out,
                        pre_fix_hits=-1, pre_fix_hit_at_sink=False,
                        post_fix_hits=-1, post_fix_hit_at_sink=False,
                        error=f"validate_one exception: {type(e).__name__}: {e}",
                    )
                results[qid].append(res)
    finally:
        _remove_wildcard_yaml()

    ts = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = out_dir / f"query_validation_{corpus}_{ts}.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_render_markdown(results, manifest_path, corpus=corpus))
    return out_path


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------

def _render_markdown(
    results: dict[str, list[CVEValidationResult]],
    manifest_path: Path,
    corpus: str = "calibration",
) -> str:
    lines = [
        f"# CodeQL query validation report — {corpus}",
        "",
        f"Manifest: `{manifest_path}`",
        f"Generated: {dt.datetime.now(dt.UTC).isoformat(timespec='seconds')}",
        "",
        "## Per-query summary",
        "",
        "| Query | calibration CVEs | recall hits | post-fix clean | errors |",
        "|---|---:|---:|---:|---:|",
    ]
    for qid in QUERY_IDS:
        rs = results.get(qid) or []
        n_cves = len(rs)
        recall = sum(1 for r in rs if r.pre_fix_hit_at_sink)
        clean = sum(1 for r in rs if not r.post_fix_hit_at_sink and r.error is None)
        errors = sum(1 for r in rs if r.error)
        lines.append(f"| {qid} | {n_cves} | {recall} | {clean} | {errors} |")
    lines.append("")
    for qid in QUERY_IDS:
        rs = results.get(qid) or []
        if not rs:
            continue
        lines.extend(["",
                      f"## {qid}",
                      "",
                      "| CVE | held_out | pre-fix hits | hit-at-sink | post-fix hits | post-fix-clean | pre-only paths | path-verdict | error |",
                      "|---|---|---:|---:|---:|---:|---:|:--:|---|"])
        for r in rs:
            n_pre_only = len(r.pre_only_paths_at_sink)
            # PR 4.6.1 path-verdict: a pre-only path (entry, sink) tuple
            # that doesn't appear post-fix means at least one ungated
            # chain was closed. Equivalent to "fix worked" for that path.
            if r.error:
                path_verdict = ""
            elif n_pre_only > 0:
                path_verdict = "PASS"
            elif r.pre_fix_hit_at_sink and not r.post_fix_hit_at_sink:
                # File-level fallback: pre-fix had any hit at sink_file
                # and post-fix has none. This is the strict PR 4.6 form.
                path_verdict = "PASS (file)"
            else:
                path_verdict = "FAIL"
            lines.append(
                f"| {r.cve} | {'YES' if r.held_out else 'no'} | "
                f"{r.pre_fix_hits} | "
                f"{'YES' if r.pre_fix_hit_at_sink else 'no'} | "
                f"{r.post_fix_hits} | "
                f"{'YES' if not r.post_fix_hit_at_sink and not r.error else 'no'} | "
                f"{n_pre_only} | "
                f"{path_verdict} | "
                f"{r.error or ''} |"
            )
    return "\n".join(lines) + "\n"
