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

def _project_clone_path(project: str) -> Path:
    return CLONES_ROOT / (project.replace("/", "_") + ".git")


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
    """Tiny per-project DB. No autobuild, no Maven."""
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
    cmd = [
        _codeql_bin(), "database", "create", str(dest),
        "--language=java", "--build-mode=none",
        f"--source-root={source_root}",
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


def _write_wildcard_yaml() -> None:
    """Add wildcard catalog rows so Q1..Q6 and SM1 fall back to AST-shape
    match. Sinks.qll::isCatalogRowOfType + StateMutationSinks.qll::
    isStateMutationCatalogRow both recognise file="*", lineno=0."""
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


def validate_one(
    cve: CalibrationCVE,
    query_id: str,
    *,
    workspace: Path | None = None,
    keep_workspace: bool = False,
) -> CVEValidationResult:
    """Build pre- and post-fix DBs scoped to one project, run Qn, classify."""
    workspace = workspace or Path(tempfile.mkdtemp(prefix=f"absp-cqval-{cve.cve}-"))
    pre_root = workspace / "pre"
    post_root = workspace / "post"
    pre_db = workspace / "pre.db"
    post_db = workspace / "post.db"
    pre_sarif = workspace / f"pre_{query_id}.sarif"
    post_sarif = workspace / f"post_{query_id}.sarif"

    if not _checkout_into(cve.project, cve.parent_sha, pre_root):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id, held_out=cve.held_out,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error=f"checkout parent_sha failed",
        )
    if not _checkout_into(cve.project, cve.fix_sha, post_root):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id, held_out=cve.held_out,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error="checkout fix_sha failed",
        )

    if not _build_db(pre_root, pre_db):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id, held_out=cve.held_out,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error="pre-fix DB build failed",
        )
    if not _build_db(post_root, post_db):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id, held_out=cve.held_out,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error="post-fix DB build failed",
        )

    pre_n, pre_paths = _run_query_on_db(pre_db, query_id, pre_sarif)
    post_n, post_paths = _run_query_on_db(post_db, query_id, post_sarif)
    pre_hit = _hit_at_sink_file(pre_paths, query_id, cve.sink_file, cve.sink_line)
    post_hit = _hit_at_sink_file(post_paths, query_id, cve.sink_file, cve.sink_line)

    # Persist SARIFs out of the workspace before cleanup so the per-CVE
    # finding set survives for post-hoc spot-checks. The validate run's
    # markdown report only carries booleans; the raw SARIFs let the
    # maintainer eyeball (file, function) overlap for the (file, function)
    # acceptance flavour without re-running the full smoke.
    SARIF_KEEP_DIR = Path("data") / "calibration_scratch"
    SARIF_KEEP_DIR.mkdir(parents=True, exist_ok=True)
    for src in (*pre_paths, *post_paths):
        if not src.exists():
            continue
        dst = SARIF_KEEP_DIR / f"sarif_{cve.cve}_{src.name}"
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
                      "| CVE | held_out | pre-fix hits | hit-at-sink | post-fix hits | post-fix-clean | error |",
                      "|---|---|---:|---:|---:|---:|---|"])
        for r in rs:
            lines.append(
                f"| {r.cve} | {'YES' if r.held_out else 'no'} | "
                f"{r.pre_fix_hits} | "
                f"{'YES' if r.pre_fix_hit_at_sink else 'no'} | "
                f"{r.post_fix_hits} | "
                f"{'YES' if not r.post_fix_hit_at_sink and not r.error else 'no'} | "
                f"{r.error or ''} |"
            )
    return "\n".join(lines) + "\n"
