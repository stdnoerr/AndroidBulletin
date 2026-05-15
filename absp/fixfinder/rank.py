"""Score and persist fix-finder candidates.

A ``Candidate`` produced by ``candidates.py`` already passed the coarse filter
(bug-trailer match or CVE-id-in-message). This module assigns a confidence
score, auto-confirms high-scoring candidates by writing ``fix_commit`` rows,
and flags the remaining ambiguous ones for LLM rerank.

Scoring rubric
--------------
- ``bug-trailer`` match → 1.00. Hard signal — Google's commit trailers are not
  ambiguous. Multiple commits per CVE are expected (per-version backports).
- ``cve-in-message`` match → 0.90. CVE IDs sometimes appear in commit
  subjects/bodies post-embargo. Strong but not bulletproof — the message could
  reference the CVE without being the fix (e.g., a follow-up).
- Future signals (not yet implemented): subject regex hints, file-overlap with
  prior backports, date proximity to bulletin month.

Auto-confirm threshold: ``confidence >= 0.9``. Below that, the candidate is
left in the candidate table (no schema change yet — we keep them in-memory and
hand them to the LLM rerank step in the same pipeline run).
"""
from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass

from absp.db import store
from absp.fixfinder.candidates import Candidate

log = logging.getLogger(__name__)

AUTO_CONFIRM_THRESHOLD = 0.9


@dataclass(slots=True)
class ScoredCandidate:
    candidate: Candidate
    confidence: float
    score_reason: str


def score(candidate: Candidate) -> ScoredCandidate:
    if candidate.match_reason == "bug-trailer":
        return ScoredCandidate(candidate, 1.0, "Bug: trailer exact match")
    if candidate.match_reason == "cve-in-message":
        return ScoredCandidate(candidate, 0.9, "CVE id present in commit message")
    return ScoredCandidate(candidate, 0.5, candidate.match_reason)


def persist_high_confidence(conn: sqlite3.Connection, scored: list[ScoredCandidate]) -> dict[str, int]:
    """Persist all candidates whose confidence >= AUTO_CONFIRM_THRESHOLD as
    ``fix_commit`` rows. Promote the corresponding CVEs to ``fix_state='confirmed'``.

    Returns a stats dict.
    """
    confirmed_cves: set[str] = set()
    n_persisted = 0
    n_below = 0
    for s in scored:
        if s.confidence < AUTO_CONFIRM_THRESHOLD:
            n_below += 1
            continue
        store.upsert_fix_commit(
            conn,
            cve_id=s.candidate.cve_id,
            source="fixfinder-bug-trailer" if s.candidate.match_reason == "bug-trailer"
                   else "fixfinder-cve-in-message",
            confidence=s.confidence,
            project=s.candidate.project,
            commit_hash=s.candidate.commit_hash,
            subject=s.candidate.subject,
            bug_trailer=s.candidate.bug_trailer,
            author_date=s.candidate.author_date,
        )
        n_persisted += 1
        confirmed_cves.add(s.candidate.cve_id)

    for cid in confirmed_cves:
        conn.execute(
            """UPDATE cve SET fix_state = 'confirmed',
                              notes = COALESCE(notes || ' | ', '') || ?,
                              updated_at = datetime('now')
               WHERE cve_id = ? AND fix_state = 'pending'""",
            ("fix-finder: auto-confirmed via Bug:-trailer / CVE-id match", cid),
        )
    return {
        "persisted": n_persisted,
        "cves_confirmed": len(confirmed_cves),
        "below_threshold": n_below,
    }
