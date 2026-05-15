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


# Map query_id -> .ql file path. Q2/Q3 are reserved-unused — see
# absp/codeql/__init__.py::RESERVED_QUERY_IDS for why.
_QUERY_FILES = {
    "Q1": QUERIES_DIR / "Q1_path_injection.ql",
    "Q4": QUERIES_DIR / "Q4_identity_clear_no_gate.ql",
    "Q5": QUERIES_DIR / "Q5_stub_no_perm_check.ql",
    "Q6": QUERIES_DIR / "Q6_cross_user_id_to_path.ql",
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
    """Invoke `codeql database analyze` for ONE query. Returns SARIF path,
    raw result count, elapsed seconds.

    Clears stale lock files before invocation; the previous run's SIGKILL
    can otherwise mask itself as "cache directory is already locked."
    """
    import time
    ql_file = _QUERY_FILES.get(query_id)
    if ql_file is None or not ql_file.exists():
        raise FileNotFoundError(f"query file for {query_id} not found")
    if sarif_out is None:
        sarif_out = Path(tempfile.mkdtemp(prefix="absp-codeql-")) / f"{query_id}.sarif"
    sarif_out.parent.mkdir(parents=True, exist_ok=True)

    _clear_stale_db_locks(db_path)

    cmd = [
        _codeql_bin(), "database", "analyze", str(db_path),
        str(ql_file),
        "--format=sarif-latest",
        "--output", str(sarif_out),
        "--rerun",
    ]
    log.info("running: %s", " ".join(cmd))
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    finally:
        # Belt-and-braces: even on TimeoutExpired, leave the DB in a state
        # ready for re-analyze.
        _clear_stale_db_locks(db_path)
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        log.warning("codeql analyze exit=%d: %s", proc.returncode,
                    proc.stderr.strip()[-1000:])

    n_raw = 0
    if sarif_out.exists():
        n_raw = _count_sarif_results(sarif_out)
    return sarif_out, n_raw, elapsed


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
