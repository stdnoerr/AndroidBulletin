"""Run Q1..Q6 against a built CodeQL DB and upsert candidates into the DB.

For each query selected, this orchestrator:
  1. Invokes `codeql database analyze` writing SARIF to a temp file.
  2. Parses SARIF and converts each result into a candidate row, scoped
     to the query_id (Q1..Q6) so downstream tools can filter.
  3. Calls absp.db.store.upsert_candidate(state='triage-needed', ...).

Path normalisation: SARIF reports physicalLocation.artifactLocation.uri
relative to the DB's source-root, which is what the catalog uses. We
strip a leading "file://" if present and pass the rest verbatim.
"""
from __future__ import annotations

import json
import logging
import shutil
import subprocess
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path

from absp.codeql import DB_ROOT, PACK_DIR, QUERIES_DIR, QUERY_IDS
from absp.db import store

log = logging.getLogger(__name__)


# Map query_id -> list of .ql files. Q6 is split into Q6a + Q6b for
# perf reasons (int + String combined source set produced pathological
# join plans on smaller DBs); both register under query_id='Q6'.
# Q2/Q3 are reserved-unused.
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
    # PR4.5 state_mutation catalog
    "SM1": [QUERIES_DIR / "state_mutation" / "SM1_state_write_no_gate.ql"],
    # PR4.6 control_transfer catalog
    "CT1": [
        QUERIES_DIR / "control_transfer" / "CT1_caller_identity_not_consumed.ql",
    ],
}


@dataclass
class QueryResult:
    query_id: str
    raw_results: int        # rows in SARIF
    upserted: int           # rows written to candidate table
    sarif_path: Path
    elapsed_seconds: float


def _codeql_bin() -> str:
    found = shutil.which("codeql")
    if found:
        return found
    raise RuntimeError("codeql CLI not found")


def _clear_stale_db_locks(db_path: Path) -> None:
    """Clean leftover lock files from a prior analyze that was SIGKILL'd.

    CodeQL's IMB disk cache (db-java/.../cache/.lock) and the database's
    locks/ dir survive a hard kill, leading to "cache directory is
    already locked by another running process" on the next analyze.
    Removing the lockfiles before invocation makes retries idempotent.
    """
    candidates = [
        db_path / "locks",
        db_path / "db-java" / "default" / "cache" / ".lock",
    ]
    for p in candidates:
        if not p.exists():
            continue
        try:
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            else:
                p.unlink()
        except OSError as e:
            log.debug("failed to clear %s: %s", p, e)


def run_query(
    db_path: Path,
    query_id: str,
    *,
    sarif_out: Path | None = None,
    timeout: int = 5400,
) -> tuple[Path, int, float]:
    """Invoke `codeql database analyze` for the .ql file(s) backing
    query_id. Returns the LAST SARIF path written, total raw result
    count across all .ql files, and total elapsed seconds.

    Clears stale lock files before invocation; the previous run's SIGKILL
    can otherwise mask itself as "cache directory is already locked."

    Q6 is split into Q6a + Q6b under one query_id — run_query iterates
    over both files and concatenates results.
    """
    import time
    ql_files = _QUERY_FILES.get(query_id)
    if not ql_files:
        raise FileNotFoundError(f"no .ql files configured for {query_id}")
    if sarif_out is None:
        sarif_out = Path(tempfile.mkdtemp(prefix="absp-codeql-")) / f"{query_id}.sarif"
    sarif_out.parent.mkdir(parents=True, exist_ok=True)

    _clear_stale_db_locks(db_path)

    total_elapsed = 0.0
    total_raw = 0
    last_sarif = sarif_out
    for i, ql in enumerate(ql_files):
        if not ql.exists():
            raise FileNotFoundError(f"query file not found: {ql}")
        # When multiple .ql files back one query_id, write to per-file
        # SARIF and merge later. Single-file queries write directly to
        # sarif_out.
        out = sarif_out if len(ql_files) == 1 else \
              sarif_out.with_name(f"{sarif_out.stem}_part{i}.sarif")
        cmd = [
            _codeql_bin(), "database", "analyze", str(db_path),
            str(ql),
            "--format=sarif-latest",
            "--output", str(out),
            "--rerun",
            # Bumped from default ~2.7 GB. Q1's PathGraph query hits OOM
            # otherwise. Harmless for non-PathGraph queries.
            "--ram=8192",
        ]
        log.info("running: %s", " ".join(cmd))
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        finally:
            _clear_stale_db_locks(db_path)
        total_elapsed += time.monotonic() - t0
        if proc.returncode != 0:
            log.warning("codeql analyze %s exit=%d: %s", ql.name,
                        proc.returncode, proc.stderr.strip()[-500:])
        if out.exists():
            total_raw += _count_sarif_results(out)
        last_sarif = out

    # If we wrote multiple per-file SARIFs, merge into the canonical
    # sarif_out so downstream parse_sarif sees a single document.
    if len(ql_files) > 1:
        _merge_sarif_files(
            [sarif_out.with_name(f"{sarif_out.stem}_part{i}.sarif")
             for i in range(len(ql_files))],
            sarif_out,
        )

    return sarif_out, total_raw, total_elapsed


def _merge_sarif_files(inputs: list[Path], output: Path) -> None:
    """Concatenate `results` arrays from multiple SARIF files into one
    canonical SARIF document. Used for split queries (Q6a + Q6b)."""
    merged: dict | None = None
    for p in inputs:
        if not p.exists():
            continue
        try:
            d = json.loads(p.read_text())
        except Exception:
            continue
        if merged is None:
            merged = d
            continue
        for new_run, existing_run in zip(d.get("runs", []), merged.get("runs", [])):
            existing_run.setdefault("results", []).extend(new_run.get("results") or [])
    if merged is not None:
        output.write_text(json.dumps(merged))


def _count_sarif_results(sarif_path: Path) -> int:
    try:
        d = json.loads(sarif_path.read_text())
    except Exception:
        return 0
    total = 0
    for run in d.get("runs", []):
        total += len(run.get("results") or [])
    return total


@dataclass
class SarifFinding:
    query_id: str
    rule_id: str
    file: str
    line: int
    end_line: int | None
    message: str


def parse_sarif(sarif_path: Path, query_id: str) -> list[SarifFinding]:
    """Parse SARIF v2 and yield one SarifFinding per result.

    The artifactLocation.uri is the source-root-relative path — same as
    what the sweep records, so no conversion is needed.
    """
    out: list[SarifFinding] = []
    try:
        d = json.loads(sarif_path.read_text())
    except Exception as e:
        log.error("SARIF parse failed for %s: %s", sarif_path, e)
        return out
    for run in d.get("runs", []):
        for r in run.get("results") or []:
            rule_id = r.get("ruleId", "")
            msg = (r.get("message", {}) or {}).get("text", "")
            for loc in r.get("locations") or []:
                phys = (loc.get("physicalLocation") or {})
                art = phys.get("artifactLocation") or {}
                uri = art.get("uri", "")
                if uri.startswith("file://"):
                    uri = uri[7:]
                region = phys.get("region") or {}
                line = int(region.get("startLine") or 0)
                end_line = region.get("endLine")
                end_line = int(end_line) if end_line is not None else None
                if not uri or line == 0:
                    continue
                out.append(SarifFinding(
                    query_id=query_id,
                    rule_id=rule_id,
                    file=uri,
                    line=line,
                    end_line=end_line,
                    message=msg[:1024],
                ))
    return out


def upsert_findings(
    findings: list[SarifFinding],
    conn: sqlite3.Connection,
    *,
    source: str = "codeql",
) -> int:
    """Upsert SARIF findings into the candidate table. Returns count
    inserted-or-updated."""
    n = 0
    for f in findings:
        store.upsert_candidate(
            conn,
            query_id=f.query_id,
            source=source,
            file_path=f.file,
            line=f.line,
            end_line=f.end_line,
            state="triage-needed",
            message=f.message,
        )
        n += 1
    return n


def run_and_upsert(
    db_path: Path,
    conn: sqlite3.Connection,
    *,
    queries: list[str] | None = None,
    sarif_dir: Path | None = None,
) -> list[QueryResult]:
    """Run one or more queries and persist results. Returns per-query summary."""
    queries = queries or list(QUERY_IDS)
    if sarif_dir is None:
        sarif_dir = Path("reports") / "codeql" / "pr4"
    sarif_dir.mkdir(parents=True, exist_ok=True)

    summaries: list[QueryResult] = []
    for qid in queries:
        sarif_path = sarif_dir / f"{qid}.sarif"
        sarif_out, n_raw, elapsed = run_query(db_path, qid, sarif_out=sarif_path)
        findings = parse_sarif(sarif_out, qid)
        upserted = upsert_findings(findings, conn)
        summaries.append(QueryResult(
            query_id=qid,
            raw_results=n_raw,
            upserted=upserted,
            sarif_path=sarif_out,
            elapsed_seconds=elapsed,
        ))
        log.info("%s: raw=%d upserted=%d elapsed=%.1fs",
                 qid, n_raw, upserted, elapsed)
    return summaries
