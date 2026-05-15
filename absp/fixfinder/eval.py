"""Held-out evaluation harness for the fix-finder.

Picks N already-``confirmed`` CVEs at random, hides their ``fix_commit`` rows
under a SQLite SAVEPOINT, runs the full fixfinder pipeline against them, and
measures recall against the hidden ground truth. Always ROLLs back so the
caller's database is unchanged.

Metrics
-------
- **recall@1**: fraction of CVEs where the top-confidence pick is in ground truth.
- **recall@all**: fraction of CVEs where ANY pick is in ground truth.
- **strict_full**: fraction of CVEs where the picked set ⊇ ground truth (we
  found at least all the per-version backports).
- **fp_rate**: among picks for CVEs that have a hit, what fraction of picks are
  NOT in ground truth (false positives mixed in with the right answer).

Use ``run_eval()`` programmatically; ``cli.eval_fixfinder`` wires this into
``absp eval-fixfinder``.
"""
from __future__ import annotations

import json
import logging
import random
import sqlite3
from dataclasses import dataclass, field
from typing import Iterable

from absp.db import store
from absp.fixfinder import candidates as ff_candidates
from absp.fixfinder import llm as ff_llm
from absp.fixfinder import rank as ff_rank
from absp.resolve.manifest import COMPONENT_PROJECTS

log = logging.getLogger(__name__)


@dataclass(slots=True)
class CVEResult:
    cve_id: str
    component: str
    sub_component: str | None
    truth: set[str]                      # ground-truth fix_commit hashes
    picked: set[str] = field(default_factory=set)         # all hashes the pipeline produced
    top_pick: str | None = None          # highest-confidence pick's hash
    top_confidence: float = 0.0
    top_source: str | None = None        # 'fixfinder-bug-trailer' | 'fixfinder-llm' | None
    note: str = ""                       # 'no-candidates' / 'llm-empty' / etc.

    @property
    def recall_at_1(self) -> bool:
        return self.top_pick is not None and self.top_pick in self.truth

    @property
    def recall_any(self) -> bool:
        return bool(self.picked & self.truth)

    @property
    def strict_full(self) -> bool:
        return bool(self.truth) and self.truth.issubset(self.picked)

    @property
    def false_positives(self) -> set[str]:
        return self.picked - self.truth


@dataclass(slots=True)
class EvalSummary:
    n: int
    by_cve: list[CVEResult]

    def aggregate(self) -> dict[str, float | int]:
        n = self.n if self.n else 1
        recall_1 = sum(1 for r in self.by_cve if r.recall_at_1) / n
        recall_any = sum(1 for r in self.by_cve if r.recall_any) / n
        strict_full = sum(1 for r in self.by_cve if r.strict_full) / n
        with_hit = [r for r in self.by_cve if r.recall_any]
        if with_hit:
            fp_rate = sum(len(r.false_positives) for r in with_hit) / sum(len(r.picked) for r in with_hit)
        else:
            fp_rate = 0.0
        no_cands = sum(1 for r in self.by_cve if r.note == "no-candidates")
        return {
            "n": self.n,
            "recall@1": round(recall_1, 3),
            "recall@all": round(recall_any, 3),
            "strict_full_set": round(strict_full, 3),
            "fp_rate_within_hits": round(fp_rate, 3),
            "no_candidates": no_cands,
        }


# ---------------------------------------------------------------------------
# Sampling
# ---------------------------------------------------------------------------

def sample_confirmed(conn: sqlite3.Connection, *, n: int, seed: int | None = None,
                     component: str | None = None,
                     min_truth_commits: int = 1) -> list[str]:
    """Sample N confirmed CVEs whose fix_commit comes from ``bulletin-link`` —
    we want ground truth from the bulletin's own URLs, NOT from prior fix-finder
    runs (which would tautologically validate themselves)."""
    where = ["c.fix_state = 'confirmed'",
             "EXISTS (SELECT 1 FROM fix_commit fc WHERE fc.cve_id = c.cve_id AND fc.source = 'bulletin-link')"]
    params: list = []
    if component:
        where.append("c.bulletin_component = ?")
        params.append(component)
    sql = f"""SELECT c.cve_id FROM cve c
              WHERE {' AND '.join(where)}
                AND (SELECT COUNT(*) FROM fix_commit fc WHERE fc.cve_id = c.cve_id) >= ?"""
    params.append(min_truth_commits)
    rows = conn.execute(sql, params).fetchall()
    candidates = [r["cve_id"] for r in rows]
    rng = random.Random(seed)
    rng.shuffle(candidates)
    return candidates[:n]


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def run_eval(
    conn: sqlite3.Connection,
    cve_ids: list[str],
    *,
    use_llm: bool = True,
    model: str = ff_llm.DEFAULT_MODEL,
    backend: str | None = None,
    speculative: bool = True,
    unfiltered: bool = False,
    llm_concurrency: int = ff_llm.DEFAULT_LLM_CONCURRENCY,
) -> EvalSummary:
    """Run the fixfinder against a sample of confirmed CVEs after hiding their
    fix_commit rows. Restores DB state on exit (always)."""
    if not cve_ids:
        return EvalSummary(n=0, by_cve=[])

    truth: dict[str, set[str]] = {}
    metadata: dict[str, dict] = {}
    for cid in cve_ids:
        rows = conn.execute(
            "SELECT commit_hash FROM fix_commit WHERE cve_id = ?", (cid,)
        ).fetchall()
        truth[cid] = {r["commit_hash"] for r in rows}
        meta = conn.execute(
            "SELECT bulletin_component, sub_component FROM cve WHERE cve_id = ?", (cid,)
        ).fetchone()
        metadata[cid] = {
            "component": meta["bulletin_component"] if meta else "",
            "sub_component": meta["sub_component"] if meta else None,
        }

    backend = backend or ff_llm.detect_backend(model)
    if use_llm and backend == ff_llm.BACKEND_NONE:
        log.warning("eval: LLM requested but no backend; falling back to deterministic-only")
        use_llm = False

    results: list[CVEResult] = []

    # SAVEPOINT semantics: any UPDATE / DELETE inside this block is rolled back.
    conn.execute("SAVEPOINT eval")
    try:
        # Hide ground truth.
        for cid in cve_ids:
            conn.execute("DELETE FROM fix_commit WHERE cve_id = ?", (cid,))
            conn.execute(
                "UPDATE cve SET fix_state = 'pending', notes = NULL WHERE cve_id = ?", (cid,)
            )

        # Re-discover via the actual fix-finder pipeline.
        targets = list_pending_for(conn, cve_ids)
        cands = ff_candidates.find_candidates(
            conn, pending=targets, speculative=speculative, unfiltered=unfiltered,
        )
        # Deterministic auto-confirm (writes fix_commit; will be rolled back).
        scored = [ff_rank.score(c) for c in cands]
        ff_rank.persist_high_confidence(conn, scored)
        # LLM rerank for ambiguous cases (also writes fix_commit).
        if use_llm:
            ff_llm.rerank_ambiguous(conn, candidates=cands, model=model,
                                     backend=backend, concurrency=llm_concurrency)

        # Read back what the pipeline picked.
        for cid in cve_ids:
            rows = conn.execute(
                """SELECT commit_hash, source, confidence FROM fix_commit
                   WHERE cve_id = ? ORDER BY confidence DESC, commit_hash""",
                (cid,),
            ).fetchall()
            picked = {r["commit_hash"] for r in rows}
            top = rows[0] if rows else None
            note = ""
            if not picked:
                cve_cands = [c for c in cands if c.cve_id == cid]
                note = "no-candidates" if not cve_cands else "llm-empty"
            results.append(CVEResult(
                cve_id=cid,
                component=metadata[cid]["component"],
                sub_component=metadata[cid]["sub_component"],
                truth=truth[cid],
                picked=picked,
                top_pick=top["commit_hash"] if top else None,
                top_confidence=top["confidence"] if top else 0.0,
                top_source=top["source"] if top else None,
                note=note,
            ))
    finally:
        conn.execute("ROLLBACK TO SAVEPOINT eval")
        conn.execute("RELEASE SAVEPOINT eval")

    return EvalSummary(n=len(cve_ids), by_cve=results)


def list_pending_for(conn: sqlite3.Connection, cve_ids: list[str]
                     ) -> list[ff_candidates.PendingCVE]:
    """Build PendingCVE records for an explicit list of CVE IDs (which we have
    just rewound to fix_state='pending'). Mirrors ``candidates.list_pending``
    but without filtering on actual current state — needed because the SAVEPOINT
    keeps writes inside the same connection visible.
    """
    placeholders = ",".join(["?"] * len(cve_ids))
    rows = conn.execute(
        f"""SELECT c.cve_id, c.bulletin_component, c.affected_versions, c.first_seen_month,
                   GROUP_CONCAT(DISTINCT cr.buganizer_id) AS bugs
            FROM cve c JOIN cve_reference cr ON cr.cve_id = c.cve_id
            WHERE c.cve_id IN ({placeholders}) AND cr.buganizer_id IS NOT NULL
            GROUP BY c.cve_id""",
        tuple(cve_ids),
    ).fetchall()
    out: list[ff_candidates.PendingCVE] = []
    for r in rows:
        bugs = sorted({b for b in (r["bugs"] or "").split(",") if b})
        if not bugs:
            continue
        try:
            versions = json.loads(r["affected_versions"]) if r["affected_versions"] else None
        except (TypeError, json.JSONDecodeError):
            versions = None
        comp = r["bulletin_component"] or ""
        if comp not in COMPONENT_PROJECTS:
            log.debug("eval: %s has unmapped component %r — skipping", r["cve_id"], comp)
            continue
        out.append(ff_candidates.PendingCVE(
            cve_id=r["cve_id"], bulletin_component=comp,
            affected_versions=versions, bulletin_month=r["first_seen_month"],
            bug_ids=bugs,
        ))
    return out
