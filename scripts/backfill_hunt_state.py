"""One-shot backfill: populate `candidate` and reconstruct `triage_event` cost
rows from the existing reports/codeql/* JSON sidecars + _run_summary.json files.

Idempotent: candidate rows are upserted on (query_id, file_path, line); triage_event
rows are NOT deduped (re-run inserts extra rows). The script is intended to be run
once after the v2 schema migration, but a marker check at the top short-circuits
subsequent runs so accidental re-runs don't double-bill.

Reconstructed costs are best-effort — token counts come from each run's
_run_summary.json and are split evenly between the two passes (Sonnet 4.6 aware,
Haiku 4.5 blind). For the stock-subset runs (round1-stock-*/ etc.) the same
split is used; in practice this slightly underestimates Sonnet share but
matches the price-table defaults.

Usage:
    .venv/bin/python scripts/backfill_hunt_state.py [--force]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
from collections import Counter
from pathlib import Path

# project root on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from absp.db import store

log = logging.getLogger(__name__)

REPORTS_ROOT = Path("reports/codeql")
MARKER_KEY = "absp.backfill.v2"  # write to candidate.extra_json (or simply a flag row)


# Map every output directory to the implicit "run name" for triage_event extras.
RUN_DIRS = [
    "round1",
    "round2",
    "round2-semgrep",
    "round3",
    "round3-semgrep",
    "round1-stock-toctou",
    "round1-stock-pathtrav",
    "round1-stock-unreleasedlock",
]


def _state_for(sidecar_row: dict) -> str:
    """Mirror absp.hunt.report.derive_state but operate on a JSON sidecar shape."""
    s = sidecar_row.get("state")
    if s in store.HUNT_STATES:
        return s
    a = (sidecar_row.get("aware") or {}).get("verdict")
    b = (sidecar_row.get("blind") or {}).get("verdict")
    if a is None or b is None:
        return "triage-needed"
    if a == "real" and b == "real":
        return "repro-needed"
    if a == "kill" and b == "kill":
        return "dead"
    return "triage-needed"


def _backfill_candidates(conn, only_dirs: list[str]) -> int:
    """Walk every per-query JSON sidecar; upsert candidate rows."""
    n = 0
    for run_dir in only_dirs:
        d = REPORTS_ROOT / run_dir
        if not d.exists():
            continue
        for jf in d.glob("*.json"):
            if jf.name in ("_run_summary.json",):
                continue
            try:
                data = json.loads(jf.read_text())
            except Exception as e:
                log.warning("skip %s: %s", jf, e)
                continue
            if not isinstance(data, list):
                continue
            for row in data:
                f = row.get("finding", {})
                if not f.get("file_path"):
                    continue
                a = row.get("aware") or {}
                b = row.get("blind") or {}
                state = _state_for(row)
                # Sidecars carry the original engine query_id in finding.query_id;
                # fall back to filename stem.
                qid = f.get("query_id") or jf.stem
                store.upsert_candidate(
                    conn,
                    query_id=qid,
                    source=f.get("source") or "stock",
                    source_bucket=f.get("source_bucket"),
                    file_path=f["file_path"],
                    line=int(f.get("line") or 0),
                    end_line=f.get("end_line"),
                    state=state,
                    aware_verdict=a.get("verdict"),
                    blind_verdict=b.get("verdict"),
                    aware_reason=(a.get("reason") or "")[:1200] or None,
                    blind_reason=(b.get("reason") or "")[:1200] or None,
                    message=(f.get("message") or "")[:600] or None,
                )
                n += 1
    return n


def _backfill_triage_costs(conn, only_dirs: list[str]) -> int:
    """Reconstruct triage_event rows from each run's _run_summary.json.

    Each summary has total tokens_in/tokens_out across the whole run. We split
    them 50/50 between Sonnet 4.6 (aware) and Haiku 4.5 (blind) — the actual
    two-pass FP filter uses both ~equally per finding. The timestamp uses the
    file mtime of the summary file (best-effort) so `absp cost --since` filters
    sanely.
    """
    n = 0
    for run_dir in only_dirs:
        summary = REPORTS_ROOT / run_dir / "_run_summary.json"
        if not summary.exists():
            continue
        try:
            data = json.loads(summary.read_text())
        except Exception as e:
            log.warning("skip %s: %s", summary, e)
            continue
        total_in = int(data.get("tokens_in", 0) or 0)
        total_out = int(data.get("tokens_out", 0) or 0)
        if total_in == 0 and total_out == 0:
            continue
        ts = dt.datetime.fromtimestamp(summary.stat().st_mtime, dt.UTC).isoformat(timespec="seconds")
        # Split evenly between aware (Sonnet 4.6) and blind (Haiku 4.5).
        for model, frac in [("claude-sonnet-4-6", 0.5), ("claude-haiku-4-5", 0.5)]:
            in_t = int(total_in * frac)
            out_t = int(total_out * frac)
            store.record_triage_event(
                conn,
                action="llm-fp-aware" if model.startswith("claude-sonnet") else "llm-fp-blind",
                model=model,
                tokens_in=in_t,
                tokens_out=out_t,
                ts=ts,
                extra={"run": run_dir, "reconstructed": True,
                       "method": "even split of _run_summary.json totals"},
            )
            n += 1
    return n


def _already_backfilled(conn) -> bool:
    row = conn.execute(
        "SELECT 1 FROM triage_event WHERE action LIKE 'llm-fp-%' AND extra_json LIKE '%\"reconstructed\": true%' LIMIT 1"
    ).fetchone()
    return row is not None


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true",
                    help="Re-emit reconstructed triage_event rows even if marker present.")
    ap.add_argument("--dirs", nargs="*", default=RUN_DIRS,
                    help="Report subdirs under reports/codeql/ to scan.")
    args = ap.parse_args()

    conn = store.connect()
    if _already_backfilled(conn) and not args.force:
        log.info("triage_event already backfilled; pass --force to re-emit")
        # Still upsert candidates (cheap, idempotent).
        n_cand = _backfill_candidates(conn, args.dirs)
        log.info("upserted %d candidate rows (cost rows skipped)", n_cand)
        return 0

    n_cand = _backfill_candidates(conn, args.dirs)
    n_events = _backfill_triage_costs(conn, args.dirs)
    log.info("backfilled %d candidate rows + %d triage_event rows", n_cand, n_events)

    # Print state distribution as a check.
    print("Candidate state distribution after backfill:")
    for r in conn.execute("SELECT state, COUNT(*) c FROM candidate GROUP BY state ORDER BY c DESC"):
        print(f"  {r['state']:15s} {r['c']}")
    total_cost = conn.execute(
        "SELECT COALESCE(SUM(cost_usd), 0) c FROM triage_event WHERE extra_json LIKE '%reconstructed%'"
    ).fetchone()["c"]
    print(f"Reconstructed spend: ${total_cost:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
