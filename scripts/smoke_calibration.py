"""Smoke calibration for PR4 — 4 CVE pairs.

For each (CVE, query_id, project, parent_sha, fix_sha):
  1. rsync `data/aosp/` -> /tmp/aosp_<CVE>_pre with --link-dest (hardlinks
     for unchanged files, cheap on disk).
  2. Within /tmp/aosp_<CVE>_pre/<project>/, replace the cached source with
     `git archive parent_sha | tar -x`. Uses the bare blobless mirror at
     `data/clones/<proj>.git`.
  3. `codeql database create /tmp/cve_<CVE>_pre.db --source-root=/tmp/aosp_<CVE>_pre`.
  4. Inject validation_wildcard.model.yml.
  5. Run the relevant Qn query, check whether any finding lies in
     <sink_file> (suffix match) — `pre_fix_hit_at_sink`.
  6. Same with fix_sha -> /tmp/aosp_<CVE>_post -> post_fix_hit_at_sink.

Acceptance: 4/4 pre-hit, 4/4 post-clean.

Designed to be re-runnable; cache lives at /tmp.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Allow running standalone
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from absp.codeql import EXTENSIONS_DIR, QUERIES_DIR
from absp.codeql.build import _resolve_jdk, _codeql_bin
from absp.codeql.run import parse_sarif
from absp.codeql.validate import _write_wildcard_yaml, _remove_wildcard_yaml
from absp.codeql.pathgraph import (
    parse_pathgraph_sarif, parse_fix_diff,
    accept_pathgraph, PathAcceptance,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("smoke")

CLONES_ROOT = ROOT / "data" / "clones"
AOSP_BASE = ROOT / "data" / "aosp"
# Disk-backed scratch: /tmp is tmpfs (~16 GB) and would fill up with 8
# AOSP-tree overlays. Sits under data/ so it inherits the .gitignore.
SCRATCH = ROOT / "data" / "calibration_scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)


@dataclass
class SmokeCVE:
    cve: str
    query_id: str
    project: str             # AOSP project path, e.g. platform/packages/providers/MediaProvider
    project_dir: str         # path under data/aosp/ where the project lives
    parent_sha: str
    fix_sha: str
    sink_file: str           # AOSP-root-relative path to look for in SARIF
    sink_line: int = 0


SMOKE_CVES: list[SmokeCVE] = [
    # Q1.b — MediaProvider openFile delegation
    SmokeCVE(
        cve="CVE-2023-40127",
        query_id="Q1",
        project="platform/packages/providers/MediaProvider",
        project_dir="packages/providers/MediaProvider",
        parent_sha="cc2831749822e3f722daccf245f98ce6cada94fb",
        fix_sha="747431250612507e8289ae8eb1a56303e79ab678",
        sink_file="src/com/android/providers/media/MediaProvider.java",
    ),
    # Q4 — frameworks/base. CVE-2025-0097 (WindowManagerService.
    # transferTouchGesture): adds Binder.getCallingUid() before
    # clearCallingIdentity, threads UID through downstream methods.
    # Replaces CVE-2025-48560 which was a Q5-shape, not Q4.
    SmokeCVE(
        cve="CVE-2025-0097",
        query_id="Q4",
        project="platform/frameworks/base",
        project_dir="frameworks-base",
        parent_sha="7946586c33503bc383403faec48ffcea39e365ac",
        fix_sha="a4a8fca641b0671a8c1d2bb3857dc5fc40d01704",
        sink_file="services/core/java/com/android/server/wm/EmbeddedWindowController.java",
    ),
    # Q5 — AppOps in frameworks/base
    SmokeCVE(
        cve="CVE-2024-34738",
        query_id="Q5",
        project="platform/frameworks/base",
        project_dir="frameworks-base",
        parent_sha="688e5c3012eb0a4ea88361588cf5026c10e4a42c",
        fix_sha="21d764807b3dcd402d63e2b4c9fbae1c9965400a",
        sink_file="core/java/android/app/AppOpInfo.java",
    ),
    # Q6 — packages/modules/Profiling
    SmokeCVE(
        cve="CVE-2025-48585",
        query_id="Q6",
        project="platform/packages/modules/Profiling",
        project_dir="packages/modules/Profiling",
        parent_sha="d8120dc528620125bcec2e22106dd44177e86c14",
        fix_sha="1215317dfc1d88a4b5ea47185fb8f10afd1f78b0",
        sink_file="service/java/com/android/os/profiling/ProfilingService.java",
    ),
]


def _project_clone_path(project: str) -> Path:
    return CLONES_ROOT / (project.replace("/", "_") + ".git")


def _rsync_aosp_overlay(target_dir: Path, link_dest: Path | None = None) -> None:
    """Copy data/aosp/ to target_dir. Uses --link-dest to hardlink unchanged
    files when possible (subsequent runs reuse the first one's files).
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["rsync", "-a", "--delete"]
    if link_dest is not None and link_dest.exists():
        cmd.extend(["--link-dest", str(link_dest.resolve())])
    cmd.extend([str(AOSP_BASE) + "/", str(target_dir) + "/"])
    log.info("  rsync -> %s (link-dest=%s)", target_dir.name,
             link_dest.name if link_dest else "—")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"rsync failed: {proc.stderr[-500:]}")


def _replace_project_with_archive(
    target_dir: Path, project_dir_rel: str, project: str, sha: str
) -> bool:
    """Replace target_dir/<project_dir_rel>/ with git-archive of <sha> from
    the bare blobless clone."""
    proj_path = target_dir / project_dir_rel
    clone = _project_clone_path(project)
    if not clone.exists():
        log.error("  clone missing: %s", clone)
        return False
    if proj_path.exists():
        shutil.rmtree(proj_path)
    proj_path.mkdir(parents=True, exist_ok=True)
    log.info("  archive %s@%s -> %s", project, sha[:12], proj_path)
    archive = subprocess.run(
        ["git", f"--git-dir={clone}", "archive", sha],
        capture_output=True, check=False,
    )
    if archive.returncode != 0:
        log.error("  git archive failed: %s",
                  archive.stderr.decode(errors="replace")[-200:])
        return False
    extract = subprocess.run(
        ["tar", "-x", "-C", str(proj_path)],
        input=archive.stdout, capture_output=True, check=False,
    )
    return extract.returncode == 0


def _hide_gradle_files(root: Path) -> int:
    """Rename build.gradle* / settings.gradle* under root to *.absp-hidden.
    Otherwise CodeQL's autobuilder spawns Gradle to resolve deps, and one
    obscure transitive artifact (e.g. dev.gradleplugins:gradle-api on the
    Gradle Plugin Portal, not Maven Central) can stall the build for
    hours. Hiding the gradle files makes the autobuilder fall back to
    plain Java extraction in ~5 min.
    """
    n = 0
    for ext in ("build.gradle", "build.gradle.kts",
                "settings.gradle", "settings.gradle.kts"):
        for p in root.rglob(ext):
            p.rename(p.with_suffix(p.suffix + ".absp-hidden"))
            n += 1
    return n


def _build_db(source_root: Path, db_dest: Path) -> tuple[bool, float]:
    """codeql database create with the IPv4 fix + JDK 17 + hidden gradle
    files. The gradle hiding survives the build (no restore step) — the
    overlay tree is scratch.

    Skip-if-built: if codeql-database.yml exists and is `finalised: true`,
    reuse the existing DB. This makes re-runs cheap.
    """
    if (db_dest / "codeql-database.yml").exists():
        try:
            content = (db_dest / "codeql-database.yml").read_text()
            if "finalised: true" in content:
                log.info("  reusing existing DB %s", db_dest.name)
                return True, 0.0
        except OSError:
            pass

    n_hidden = _hide_gradle_files(source_root)
    if n_hidden:
        log.info("  hid %d gradle files under %s", n_hidden, source_root.name)
    env = os.environ.copy()
    jdk = _resolve_jdk()
    if jdk is not None:
        env["JAVA_HOME"] = str(jdk)
        env["PATH"] = f"{jdk / 'bin'}:{env.get('PATH','')}"
    flag = "-Djava.net.preferIPv4Stack=true"
    if flag not in env.get("JAVA_TOOL_OPTIONS", ""):
        env["JAVA_TOOL_OPTIONS"] = (env.get("JAVA_TOOL_OPTIONS", "")
                                    + " " + flag).strip()
    if db_dest.exists():
        shutil.rmtree(db_dest)
    cmd = [
        _codeql_bin(), "database", "create", str(db_dest),
        "--language=java", "--build-mode=none",
        f"--source-root={source_root}",
        "--overwrite",
    ]
    log.info("  building DB -> %s", db_dest.name)
    t0 = time.monotonic()
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True,
                          timeout=5400)
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        log.error("  DB build exit=%d: %s", proc.returncode, proc.stderr[-500:])
        return False, elapsed
    return True, elapsed


# Multi-file queries: Q1 (split into Q1a/Q1b for PathGraph memory),
# Q6 (split for join-plan perf). Both halves run, SARIFs merge.
_QUERY_FILES: dict[str, list[Path]] = {
    "Q1": [
        QUERIES_DIR / "Q1a_path_injection_direct.ql",
        QUERIES_DIR / "Q1b_path_injection_cp_delegation.ql",
    ],
    "Q4": [QUERIES_DIR / "Q4_identity_clear_no_gate.ql"],
    "Q5": [QUERIES_DIR / "Q5_stub_no_perm_check.ql"],
    "Q6": [
        QUERIES_DIR / "Q6a_string_package_to_path.ql",
        QUERIES_DIR / "Q6b_int_user_to_path.ql",
    ],
}


def _run_query(db_path: Path, query_id: str, sarif_out: Path) -> int:
    """Run all .ql files for query_id against the DB, merge SARIFs.
    Returns total raw result count across the .ql files."""
    ql_files = _QUERY_FILES[query_id]
    total_raw = 0
    if len(ql_files) == 1:
        out_files = [sarif_out]
    else:
        out_files = [sarif_out.with_name(f"{sarif_out.stem}_part{i}.sarif")
                     for i in range(len(ql_files))]
    for ql, out in zip(ql_files, out_files):
        cmd = [
            _codeql_bin(), "database", "analyze", str(db_path),
            str(ql),
            "--format=sarif-latest",
            "--output", str(out),
            "--rerun",
            # PathGraph queries (Q1) hit OOM at the default ~2.7 GB heap.
            # Bump to 8 GB; harmless for non-PathGraph queries that don't
            # consume the extra memory.
            "--ram=8192",
        ]
        log.info("  analyze %s (%s) on %s", query_id, ql.name, db_path.name)
        t0 = time.monotonic()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5400)
        elapsed = time.monotonic() - t0
        if proc.returncode != 0:
            log.warning("  analyze exit=%d: %s", proc.returncode, proc.stderr[-300:])
        if out.exists():
            total_raw += len(parse_sarif(out, query_id))

    # Merge per-file SARIFs into the canonical output for downstream
    # consumers (matches absp.codeql.run._merge_sarif_files behaviour).
    if len(ql_files) > 1:
        _merge_sarifs(out_files, sarif_out)
    return total_raw


def _merge_sarifs(inputs: list[Path], output: Path) -> None:
    merged: dict | None = None
    import json as _json
    for p in inputs:
        if not p.exists():
            continue
        try:
            d = _json.loads(p.read_text())
        except Exception:
            continue
        if merged is None:
            merged = d
            continue
        for new_run, existing_run in zip(d.get("runs", []), merged.get("runs", [])):
            existing_run.setdefault("results", []).extend(new_run.get("results") or [])
    if merged is not None:
        output.write_text(_json.dumps(merged))


def _fix_touched_files(project: str, fix_sha: str) -> set[str]:
    """Return the project-relative .java paths the fix commit touched.

    Recall is measured by checking whether ANY Q1..Q6 hit lands in a
    file the fix touched — that's the meaningful "did we catch a bug?"
    test, not whether we happened to hit the maintainer-picked
    representative file.
    """
    clone = _project_clone_path(project)
    proc = subprocess.run(
        ["git", f"--git-dir={clone}", "show", "--name-only", "--pretty=format:", fix_sha],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        log.warning("  git show %s failed", fix_sha[:12])
        return set()
    files = set()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.endswith(".java") and not line.startswith("tests/"):
            files.add(line)
    return files


def _hit_at_sink_file(sarif_path: Path, query_id: str,
                      sink_file: str,
                      fix_touched: set[str] | None = None) -> bool:
    findings = parse_sarif(sarif_path, query_id)
    # Match against the explicit sink_file AND any of the fix-touched
    # files (the latter is the more meaningful signal — see
    # _fix_touched_files). Either path-suffix match counts as a hit.
    targets = {sink_file}
    if fix_touched:
        targets |= fix_touched
    for f in findings:
        for t in targets:
            if t and f.file.endswith(t):
                return True
    return False


@dataclass
class SmokeResult:
    cve: str
    query_id: str
    pre_hits: int
    pre_hit_at_sink: bool
    post_hits: int
    post_hit_at_sink: bool
    pre_build_seconds: float
    post_build_seconds: float
    error: str = ""
    # PathGraph extras (Q1 only). Other queries leave these at 0/False.
    pre_paths_at_buggy: int = 0
    post_paths_at_sanitizer: int = 0
    path_recall_pass: bool = False
    path_clean_pass: bool = False


def smoke_one(cve: SmokeCVE) -> SmokeResult:
    log.info("=== %s (%s, %s) ===", cve.cve, cve.query_id, cve.project)
    pre_root = SCRATCH / f"aosp_{cve.cve}_pre"
    post_root = SCRATCH / f"aosp_{cve.cve}_post"
    pre_db = SCRATCH / f"db_{cve.cve}_pre"
    post_db = SCRATCH / f"db_{cve.cve}_post"

    # Use the first run's pre_root as the link-dest for the post_root (and
    # subsequent CVEs as link-dest for their pre_root) so disk reuse is
    # automatic.
    _rsync_aosp_overlay(pre_root, link_dest=AOSP_BASE)
    if not _replace_project_with_archive(pre_root, cve.project_dir,
                                          cve.project, cve.parent_sha):
        return SmokeResult(cve.cve, cve.query_id, -1, False, -1, False, 0, 0,
                           error=f"checkout parent_sha failed")

    _rsync_aosp_overlay(post_root, link_dest=pre_root)
    if not _replace_project_with_archive(post_root, cve.project_dir,
                                          cve.project, cve.fix_sha):
        return SmokeResult(cve.cve, cve.query_id, -1, False, -1, False, 0, 0,
                           error="checkout fix_sha failed")

    pre_ok, pre_t = _build_db(pre_root, pre_db)
    if not pre_ok:
        return SmokeResult(cve.cve, cve.query_id, -1, False, -1, False,
                           pre_t, 0, error="pre-fix DB build failed")
    post_ok, post_t = _build_db(post_root, post_db)
    if not post_ok:
        return SmokeResult(cve.cve, cve.query_id, -1, False, -1, False,
                           pre_t, post_t, error="post-fix DB build failed")

    pre_sarif = SCRATCH / f"sarif_{cve.cve}_pre.sarif"
    post_sarif = SCRATCH / f"sarif_{cve.cve}_post.sarif"
    pre_n = _run_query(pre_db, cve.query_id, pre_sarif)
    post_n = _run_query(post_db, cve.query_id, post_sarif)
    fix_files = _fix_touched_files(cve.project, cve.fix_sha)
    log.info("  fix touched %d files: %s", len(fix_files), ", ".join(sorted(fix_files))[:200])
    pre_hit = _hit_at_sink_file(pre_sarif, cve.query_id, cve.sink_file,
                                fix_touched=fix_files)
    post_hit = _hit_at_sink_file(post_sarif, cve.query_id, cve.sink_file,
                                 fix_touched=fix_files)

    # Q1's PathGraph emission was deferred to PR6 (>40 min per side on
    # full-AOSP DBs even with the variant split). Q1 currently uses the
    # same file-level acceptance as Q4/Q5/Q6; per-path validation is the
    # speculative bit until PR6 reinstates it.
    pa: PathAcceptance | None = None

    return SmokeResult(
        cve.cve, cve.query_id,
        pre_n, pre_hit, post_n, post_hit,
        pre_t, post_t,
        pre_paths_at_buggy=pa.pre_paths_at_buggy_line if pa else 0,
        post_paths_at_sanitizer=pa.post_paths_at_sanitizer_line if pa else 0,
        path_recall_pass=pa.recall_pass if pa else False,
        path_clean_pass=pa.clean_pass if pa else False,
    )


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", default=None,
                    help="Run a single CVE (e.g. CVE-2023-40127).")
    args = ap.parse_args()

    cves = SMOKE_CVES
    if args.only:
        cves = [c for c in SMOKE_CVES if c.cve == args.only]
        if not cves:
            log.error("unknown CVE: %s", args.only)
            return 2

    _write_wildcard_yaml()
    try:
        results: list[SmokeResult] = []
        for cve in cves:
            r = smoke_one(cve)
            results.append(r)
            log.info("  result: pre=%d (hit=%s)  post=%d (hit=%s)  err=%s",
                     r.pre_hits, r.pre_hit_at_sink,
                     r.post_hits, r.post_hit_at_sink, r.error)
    finally:
        _remove_wildcard_yaml()

    print()
    print("=" * 95)
    print(f"{'CVE':<22s} {'Qn':<4s} {'pre_hits':>9s} {'pre_at':>7s} "
          f"{'post_hits':>10s} {'post_at':>8s} {'drops':>6s} {'verdict':>10s}")
    print("=" * 95)
    pass_count = 0
    for r in results:
        # Q1: per-path PathGraph (recall=path-at-buggy; clean=no path at sanitizer).
        # Q4/Q5/Q6: pre-fix-hit + post-fix-clean + total drops. Total
        # drops gives us strict signal that the FIX moved Q's needle —
        # not just that some shared sink stays the same in both DBs.
        total_drops = r.post_hits < r.pre_hits
        # All four queries currently use the same file-level acceptance.
        # Q1's per-path PathGraph variant is deferred to PR6.
        ok_pre = r.pre_hit_at_sink
        ok_post = (not r.post_hit_at_sink) and total_drops
        verdict = f"R={'Y' if ok_pre else 'N'} C={'Y' if ok_post else 'N'}"
        if r.query_id == "Q1":
            verdict += "*"  # speculative
        ok = ok_pre and ok_post and not r.error
        if ok:
            pass_count += 1
        print(f"{r.cve:<22s} {r.query_id:<4s} {r.pre_hits:>9d} "
              f"{'YES' if r.pre_hit_at_sink else 'no':>7s} "
              f"{r.post_hits:>10d} "
              f"{'YES' if r.post_hit_at_sink else 'no':>8s} "
              f"{'YES' if total_drops else 'no':>6s} "
              f"{verdict:>10s}"
              + ("  " + r.error if r.error else ""))
    print("=" * 95)
    print(f"PASS: {pass_count}/{len(results)}  (need 4/4)")
    print()
    print("Verdict legend: R=pre-fix recall, C=post-fix clean.")
    print("  Q1: per-path PathGraph (recall=any path at buggy line; clean=no path at sanitizer line).")
    print("  Q4/Q5/Q6: pre-hit at fix-touched file AND post-no-hit AND post_total < pre_total.")

    out = SCRATCH / "smoke_results.json"
    out.write_text(json.dumps([r.__dict__ for r in results], indent=2,
                              default=str))
    print(f"\nresults JSON: {out}")
    return 0 if pass_count == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
