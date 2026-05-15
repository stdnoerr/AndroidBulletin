"""Batch PoC generator + compiler.

For every triage-needed candidate (or any --state filter):
    1. Run the generator → JSON spec (single Sonnet call, retry once).
    2. Materialize a per-candidate Gradle project (rsync template + inject
       candidate_spec.json + GeneratedAssertion.kt).
    3. Run ./gradlew assembleDebug in isolation.
    4. Record outcome onto candidate.evidence_json:
           {
             "phase": "compile",
             "spec": <PoCSpec dict | null>,
             "gen_failure": "<reason | null>",
             "build_result": "ok" | "failed" | "skipped",
             "build_log_tail": "<last 80 lines, if failed>",
             "apk_path": "<absolute path | null>",
             "tokens_in": <int>,
             "tokens_out": <int>
           }

Phase 2 only: NO deploy, NO on-device run. Compile success is the gate to
Phase 3.
"""
from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from absp.db import store
from absp.poc import is_in_attack_model, normalize_query_id
from absp.poc.generator import generate, GenerationResult
from absp.poc.schema import PoCSpec

log = logging.getLogger(__name__)


TEMPLATE_DIR = Path(__file__).resolve().parent / "templates" / "path_injection_v1"
DEFAULT_WORKSPACE = Path("data/poc_workspace")
SOURCE_CONTEXT_LINES = 25  # ±25 lines around the candidate's line


def _read_source_context(aosp_root: Path | None, file_path: str, line: int,
                          radius: int = SOURCE_CONTEXT_LINES) -> str | None:
    """Return ±`radius` lines around `line` from `aosp_root/file_path`,
    each prefixed with `>>` on the target line. Returns None when the file
    isn't reachable (so the generator can still run with degraded context)."""
    if not aosp_root or line <= 0 or not file_path:
        return None
    path = (aosp_root / file_path).resolve()
    # Guard against ../ escape via the candidate's stored path.
    try:
        path.relative_to(aosp_root.resolve())
    except (ValueError, RuntimeError):
        return None
    if not path.is_file():
        return None
    try:
        lines = path.read_text(errors="replace").splitlines()
    except Exception as e:
        log.debug("source read failed for %s: %s", path, e)
        return None
    idx = line - 1
    start = max(0, idx - radius)
    end = min(len(lines), idx + radius + 1)
    out: list[str] = []
    for i in range(start, end):
        marker = ">>" if i == idx else "  "
        out.append(f"{i+1:5d} {marker} {lines[i]}")
    return "\n".join(out)


@dataclass
class BatchOutcome:
    candidate_id: int
    spec_ok: bool
    build_ok: bool
    apk_path: str | None
    gen_failure: str | None
    build_failure: str | None
    tokens_in: int
    tokens_out: int


# ---------------------------------------------------------------------------
# Per-candidate project materialization
# ---------------------------------------------------------------------------

def _candidate_dir(workspace: Path, candidate_id: int) -> Path:
    return workspace / f"candidate-{candidate_id:06d}"


def _instantiate_template(workspace: Path, candidate_id: int, spec: PoCSpec,
                           android_sdk_root: str | None) -> Path:
    """Copy the template into a per-candidate dir, inject spec + assertion +
    local.properties. Returns the candidate's project root."""
    dst = _candidate_dir(workspace, candidate_id)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(TEMPLATE_DIR, dst,
                     ignore=shutil.ignore_patterns(".gradle", "build", "*.iml"))

    # Inject the candidate spec into assets
    spec_dict = spec.to_dict()
    spec_dict["candidate_id"] = candidate_id
    (dst / "app" / "src" / "main" / "assets" / "candidate_spec.json").write_text(
        json.dumps(spec_dict, indent=2)
    )

    # Inject the generated assertion. The spec's evidence.assertion is bound
    # to `outcome: CallOutcome` inside `evaluate`.
    assertion = spec.evidence.assertion.strip()
    gen_kt = f"""package com.absp.verify

// GENERATED — overwritten by absp.poc.batch.
// candidate_id={candidate_id}
// evidence.type={spec.evidence.type.value}
object GeneratedAssertion {{
    @JvmStatic
    fun evaluate(outcome: CallOutcome): Boolean {{
        return {assertion}
    }}
}}
"""
    gen_dir = dst / "app" / "src" / "main" / "generated" / "com" / "absp" / "verify"
    gen_dir.mkdir(parents=True, exist_ok=True)
    (gen_dir / "GeneratedAssertion.kt").write_text(gen_kt)

    if android_sdk_root:
        (dst / "local.properties").write_text(f"sdk.dir={android_sdk_root}\n")
    return dst


# ---------------------------------------------------------------------------
# Gradle invocation
# ---------------------------------------------------------------------------

def _run_assemble(project_dir: Path, *,
                   java_home: str | None,
                   gradle_args: list[str] | None = None,
                   timeout_s: int = 600) -> tuple[bool, str, str | None]:
    """Run ./gradlew assembleDebug in project_dir. Returns
    (success, log_tail, apk_path)."""
    env = os.environ.copy()
    if java_home:
        env["JAVA_HOME"] = java_home
        env["PATH"] = f"{java_home}/bin:" + env.get("PATH", "")
    # Avoid daemon for cleaner isolation. --offline if you've warmed the caches.
    args = ["./gradlew", "assembleDebug", "--no-daemon"]
    if gradle_args:
        args.extend(gradle_args)
    try:
        proc = subprocess.run(
            args, cwd=project_dir, env=env,
            capture_output=True, text=True,
            timeout=timeout_s, check=False,
        )
    except FileNotFoundError as e:
        return False, f"gradlew not executable: {e}", None
    except subprocess.TimeoutExpired:
        return False, f"timeout after {timeout_s}s", None

    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        # Tail the last 80 lines of output for failure detail
        tail = "\n".join(out.splitlines()[-80:])
        return False, tail, None
    apk = project_dir / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    return True, "BUILD SUCCESSFUL", str(apk) if apk.exists() else None


# ---------------------------------------------------------------------------
# Single-candidate pipeline
# ---------------------------------------------------------------------------

def _process_one(candidate: dict, workspace: Path,
                  java_home: str | None,
                  android_sdk_root: str | None,
                  compile_enabled: bool,
                  timeout_s: int,
                  aosp_root: Path | None = None) -> BatchOutcome:
    cid = candidate["id"]
    qid = candidate.get("query_id") or ""
    log.info("candidate %d (%s @ %s:%s)", cid,
             qid, candidate.get("file_path"), candidate.get("line"))

    # 0) attack-model gate — skip without LLM call if out-of-model.
    if not is_in_attack_model(qid):
        norm = normalize_query_id(qid)
        evidence_skipped = {
            "phase": "gate",
            "reason": "attack_model_mismatch",
            "query_id": qid,
            "normalized_pid": norm,
            "spec": None,
            "gen_failure": None,
            "build_result": "skipped",
            "build_log_tail": None,
            "apk_path": None,
            "tokens_in": 0,
            "tokens_out": 0,
        }
        _write_evidence(cid, evidence_skipped)
        return BatchOutcome(
            candidate_id=cid, spec_ok=False, build_ok=False,
            apk_path=None,
            gen_failure="attack_model_mismatch",
            build_failure=None,
            tokens_in=0, tokens_out=0,
        )

    # Enrich with source context if AOSP root is configured.
    candidate = dict(candidate)
    candidate["source_context"] = _read_source_context(
        aosp_root, candidate.get("file_path") or "", int(candidate.get("line") or 0)
    )

    # 1) generate
    result: GenerationResult = generate(candidate)

    # Build the evidence_json blob early — write whether or not compile runs.
    evidence: dict = {
        "phase": "compile",
        "spec": result.spec.to_dict() if result.spec else None,
        "gen_failure": result.failure_reason,
        "build_result": "skipped",
        "build_log_tail": None,
        "apk_path": None,
        "tokens_in": result.tokens_in,
        "tokens_out": result.tokens_out,
        "source_context_attached": candidate["source_context"] is not None,
    }

    if result.spec is None:
        # Spec failed; record + early-return.
        _write_evidence(cid, evidence)
        return BatchOutcome(
            candidate_id=cid, spec_ok=False, build_ok=False,
            apk_path=None, gen_failure=result.failure_reason,
            build_failure=None,
            tokens_in=result.tokens_in, tokens_out=result.tokens_out,
        )

    if not compile_enabled:
        evidence["build_result"] = "skipped"
        _write_evidence(cid, evidence)
        return BatchOutcome(
            candidate_id=cid, spec_ok=True, build_ok=False,
            apk_path=None, gen_failure=None, build_failure="compile_disabled",
            tokens_in=result.tokens_in, tokens_out=result.tokens_out,
        )

    # 2) materialize
    try:
        project_dir = _instantiate_template(workspace, cid, result.spec, android_sdk_root)
    except Exception as e:
        evidence["build_result"] = "failed"
        evidence["build_log_tail"] = f"template_copy: {type(e).__name__}: {str(e)[:300]}"
        _write_evidence(cid, evidence)
        return BatchOutcome(
            candidate_id=cid, spec_ok=True, build_ok=False,
            apk_path=None, gen_failure=None,
            build_failure=evidence["build_log_tail"],
            tokens_in=result.tokens_in, tokens_out=result.tokens_out,
        )

    # 3) assemble
    ok, tail, apk = _run_assemble(project_dir, java_home=java_home, timeout_s=timeout_s)
    evidence["build_result"] = "ok" if ok else "failed"
    evidence["build_log_tail"] = tail if not ok else None
    evidence["apk_path"] = apk
    _write_evidence(cid, evidence)

    return BatchOutcome(
        candidate_id=cid, spec_ok=True, build_ok=ok,
        apk_path=apk, gen_failure=None,
        build_failure=None if ok else tail,
        tokens_in=result.tokens_in, tokens_out=result.tokens_out,
    )


def _write_evidence(candidate_id: int, evidence: dict) -> None:
    """Open a short-lived connection per write — keeps thread contention low."""
    conn = store.connect()
    try:
        store.set_candidate_evidence(conn, candidate_id, evidence)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Batch driver
# ---------------------------------------------------------------------------

def _load_candidates(conn: sqlite3.Connection, *,
                      state: str, limit: int | None) -> list[dict]:
    sql = (
        "SELECT id, query_id, source, source_bucket, file_path, line, end_line, "
        "       state, aware_verdict, blind_verdict, aware_reason, blind_reason, message "
        "FROM candidate WHERE state = ? ORDER BY id"
    )
    args: tuple = (state,)
    if limit is not None:
        sql += " LIMIT ?"
        args = (state, limit)
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def run_batch(*,
              state: str = "triage-needed",
              limit: int | None = None,
              workspace: Path = DEFAULT_WORKSPACE,
              java_home: str | None = None,
              android_sdk_root: str | None = None,
              concurrency: int = 1,
              compile_enabled: bool = True,
              timeout_s: int = 600,
              aosp_root: Path | None = None,
              ) -> dict:
    """Process every candidate in `state`. Concurrency >1 parallelizes the
    LLM call AND the assembleDebug runs; bump cautiously, the Gradle daemon
    is OFF so each build is heavy.

    Returns a summary dict.
    """
    workspace.mkdir(parents=True, exist_ok=True)
    conn = store.connect()
    candidates = _load_candidates(conn, state=state, limit=limit)
    conn.close()

    log.info("batch on %d candidates (state=%s, concurrency=%d, compile=%s)",
             len(candidates), state, concurrency, compile_enabled)

    started = time.time()
    outcomes: list[BatchOutcome] = []

    if concurrency <= 1:
        for c in candidates:
            outcomes.append(_process_one(c, workspace, java_home, android_sdk_root,
                                          compile_enabled, timeout_s,
                                          aosp_root=aosp_root))
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = [pool.submit(_process_one, c, workspace, java_home, android_sdk_root,
                                 compile_enabled, timeout_s, aosp_root)
                     for c in candidates]
            for fut in as_completed(futs):
                outcomes.append(fut.result())

    elapsed = time.time() - started

    summary = {
        "candidates": len(candidates),
        # Out-of-attack-model candidates are short-circuited at the gate before
        # any LLM spend. Counted separately from spec failures.
        "out_of_model": sum(
            1 for o in outcomes
            if o.gen_failure == "attack_model_mismatch"
        ),
        "specs_generated": sum(1 for o in outcomes if o.spec_ok),
        "specs_failed": sum(
            1 for o in outcomes
            if not o.spec_ok and o.gen_failure != "attack_model_mismatch"
        ),
        "builds_ok": sum(1 for o in outcomes if o.build_ok),
        # Spec-ok but compile didn't run because the operator passed --no-compile.
        "builds_skipped": sum(
            1 for o in outcomes
            if o.spec_ok and not o.build_ok and o.build_failure == "compile_disabled"
        ),
        # Spec-ok and gradle was invoked but assemble exited non-zero (or template
        # copy failed). These are the real "Z failed" rows of the summary.
        "builds_failed": sum(
            1 for o in outcomes
            if o.spec_ok and not o.build_ok and o.build_failure != "compile_disabled"
        ),
        "tokens_in": sum(o.tokens_in for o in outcomes),
        "tokens_out": sum(o.tokens_out for o in outcomes),
        "elapsed_s": round(elapsed, 1),
        "workspace": str(workspace),
    }
    return summary
