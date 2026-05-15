"""Validate Q1..Q6 against the calibration CVE corpus.

The protocol (from PR4 spec, non-negotiable):
  1. For each Qn the maintainer hand-picks >=3 CVEs whose fix added the
     gate the query checks for.
  2. For each calibration CVE we build a CodeQL DB at the parent SHA of
     the fix commit (the pre-fix state). The query is run; we expect at
     least one finding at the buggy sink (recall).
  3. We also build a CodeQL DB at the fix commit itself (post-fix state)
     and re-run the query. We expect zero findings at the buggy sink
     (the gate-set actually discriminates).

This module reads a calibration manifest (scripts/codeql_litmus.yml):

  schema_version: 1
  queries:
    Q1:
      - cve: CVE-2024-43093
        project: platform/frameworks/base
        fix_sha: <fix commit sha>
        parent_sha: <parent commit sha>
        sink_file: frameworks-base/services/.../PackageInstallerSession.java
        sink_line: 1904
    Q2: []
    Q3: [...]
    ...

For each entry, we:
  - git -C <clone> show parent_sha:<sink_file> -> temp dir
  - run absp.codeql.build against a synthesized source tree at the right SHA
  - codeql analyze just Q<n>
  - record hit/miss/post-fix-clean per CVE

Output: markdown report at data/query_validation_<ts>.md.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from absp.codeql import DB_ROOT, QUERY_IDS
from absp.codeql.build import build_database
from absp.codeql.run import run_query, parse_sarif

log = logging.getLogger(__name__)

DEFAULT_MANIFEST = Path("scripts") / "codeql_litmus.yml"
DEFAULT_REPORT_DIR = Path("data")


@dataclass
class CalibrationCVE:
    cve: str
    project: str
    fix_sha: str
    parent_sha: str
    sink_file: str
    sink_line: int


@dataclass
class CVEValidationResult:
    cve: str
    query_id: str
    pre_fix_hits: int
    pre_fix_hit_at_sink: bool
    post_fix_hits: int
    post_fix_hit_at_sink: bool
    error: str | None = None


def _load_manifest(path: Path) -> dict[str, list[CalibrationCVE]]:
    if not path.exists():
        log.warning("no calibration manifest at %s; returning empty corpus", path)
        return {qid: [] for qid in QUERY_IDS}
    data = yaml.safe_load(path.read_text())
    out: dict[str, list[CalibrationCVE]] = {qid: [] for qid in QUERY_IDS}
    for qid, entries in (data.get("queries") or {}).items():
        if qid not in QUERY_IDS:
            log.warning("calibration manifest references unknown query %s; skipping", qid)
            continue
        for e in entries:
            out[qid].append(CalibrationCVE(
                cve=e["cve"],
                project=e["project"],
                fix_sha=e["fix_sha"],
                parent_sha=e["parent_sha"],
                sink_file=e["sink_file"],
                sink_line=int(e["sink_line"]),
            ))
    return out


def _checkout_into(project: str, sha: str, clones_root: Path,
                   dest: Path) -> bool:
    """`git --git-dir=<bare-clone> archive <sha> | tar -x` into dest. Cheap
    enough on shallow blobless mirrors; preserves the source tree at the
    right state.

    Returns False if the SHA isn't reachable (the blobless clone may need
    a `git fetch <sha>` first).
    """
    slug = project.replace("/", "_")
    clone = clones_root / f"{slug}.git"
    if not clone.exists():
        log.error("clone not found for %s at %s", project, clone)
        return False
    dest.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["git", f"--git-dir={clone}", "archive", sha],
            capture_output=True, check=False,
        )
    except Exception as e:
        log.error("git archive failed: %s", e)
        return False
    if proc.returncode != 0:
        log.warning("git archive %s: %s", sha, proc.stderr.decode(errors="replace")[-200:])
        return False
    extract = subprocess.run(
        ["tar", "-x", "-C", str(dest)],
        input=proc.stdout, capture_output=True, check=False,
    )
    return extract.returncode == 0


def validate_one(
    cve: CalibrationCVE,
    query_id: str,
    *,
    clones_root: Path = Path("data") / "clones",
    workspace: Path | None = None,
) -> CVEValidationResult:
    """Build pre-fix + post-fix DBs and report hit/clean. Heavyweight —
    one call = two CodeQL DB builds + two analyze runs.
    """
    workspace = workspace or Path(tempfile.mkdtemp(prefix="absp-cqval-"))
    pre_root = workspace / "pre"
    post_root = workspace / "post"

    if not _checkout_into(cve.project, cve.parent_sha, clones_root, pre_root):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error=f"failed to checkout parent_sha={cve.parent_sha} for {cve.project}",
        )
    if not _checkout_into(cve.project, cve.fix_sha, clones_root, post_root):
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error=f"failed to checkout fix_sha={cve.fix_sha} for {cve.project}",
        )

    pre_db = workspace / "pre.db"
    post_db = workspace / "post.db"
    pre_build = build_database(pre_root, cve.cve + "_pre", db_root=workspace)
    post_build = build_database(post_root, cve.cve + "_post", db_root=workspace)
    if pre_build.exit_code != 0 or post_build.exit_code != 0:
        return CVEValidationResult(
            cve=cve.cve, query_id=query_id,
            pre_fix_hits=-1, pre_fix_hit_at_sink=False,
            post_fix_hits=-1, post_fix_hit_at_sink=False,
            error=f"DB build exit pre={pre_build.exit_code} post={post_build.exit_code}",
        )

    pre_sarif, pre_n, _ = run_query(pre_build.db_path, query_id)
    post_sarif, post_n, _ = run_query(post_build.db_path, query_id)
    pre_findings = parse_sarif(pre_sarif, query_id)
    post_findings = parse_sarif(post_sarif, query_id)

    pre_hit = any(
        f.file.endswith(cve.sink_file) and abs(f.line - cve.sink_line) <= 5
        for f in pre_findings
    )
    post_hit = any(
        f.file.endswith(cve.sink_file) and abs(f.line - cve.sink_line) <= 5
        for f in post_findings
    )
    return CVEValidationResult(
        cve=cve.cve, query_id=query_id,
        pre_fix_hits=pre_n, pre_fix_hit_at_sink=pre_hit,
        post_fix_hits=post_n, post_fix_hit_at_sink=post_hit,
    )


def validate_all(
    manifest_path: Path = DEFAULT_MANIFEST,
    *,
    queries: list[str] | None = None,
    out_dir: Path = DEFAULT_REPORT_DIR,
) -> Path:
    """Run the full validation cycle and write a markdown report."""
    manifest = _load_manifest(manifest_path)
    queries = queries or list(QUERY_IDS)
    results: dict[str, list[CVEValidationResult]] = {}
    for qid in queries:
        results[qid] = []
        for cve in manifest.get(qid, []):
            log.info("validating %s for %s", cve.cve, qid)
            res = validate_one(cve, qid)
            results[qid].append(res)

    ts = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = out_dir / f"query_validation_{ts}.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_render_markdown(results, manifest_path))
    return out_path


def _render_markdown(results: dict[str, list[CVEValidationResult]],
                     manifest_path: Path) -> str:
    lines = [
        "# CodeQL query validation report",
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
        lines.extend(["", f"## {qid}", "",
                      "| CVE | pre-fix hits | hit-at-sink | post-fix hits | post-fix-clean | error |",
                      "|---|---:|---:|---:|---:|---|"])
        for r in rs:
            lines.append(
                f"| {r.cve} | {r.pre_fix_hits} | "
                f"{'YES' if r.pre_fix_hit_at_sink else 'no'} | "
                f"{r.post_fix_hits} | "
                f"{'YES' if not r.post_fix_hit_at_sink and not r.error else 'no'} | "
                f"{r.error or ''} |"
            )
    return "\n".join(lines) + "\n"
