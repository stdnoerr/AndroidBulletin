"""Retrieve corpus-based few-shot examples for the LLM fix-finder.

For a pending CVE in component X / sub_component Y, retrieve up to K confirmed
``(CVE, fix_commit)`` pairs from the same sub_component (preferred) or same
bulletin_component (fallback). Embed those as positive in-context examples in
the LLM prompt so the model has a concrete reference of what a real fix for
this surface looks like.

This addresses the "surface similarity" failure mode we saw in the audit (the
LLM picking a same-shaped-but-unrelated commit when no candidate actually fits).
"""
from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass

log = logging.getLogger(__name__)

EXAMPLE_MESSAGE_CHARS = 800   # truncate example messages so the prompt stays small


@dataclass(slots=True)
class Example:
    cve_id: str
    severity: str | None
    type: str | None
    sub_component: str | None
    project: str
    commit_hash: str
    subject: str
    message_excerpt: str


def retrieve_examples(
    conn: sqlite3.Connection,
    *,
    cve_id: str,
    bulletin_component: str,
    sub_component: str | None,
    k: int = 2,
) -> list[Example]:
    """Return up to K reference examples from the corpus.

    Selection priority:
    1. Same ``sub_component`` (when set), most recent confirmed-bulletin-link fixes first.
    2. Same ``bulletin_component``, falling back when sub-component matches < K.
    3. Excludes the CVE under evaluation.
    """
    rows = _query_pool(conn, bulletin_component, sub_component, exclude_cve=cve_id)
    out: list[Example] = []
    seen_cves: set[str] = set()
    for r in rows:
        if r["cve_id"] in seen_cves:
            continue
        seen_cves.add(r["cve_id"])
        msg = r["raw_message"] or ""
        if len(msg) > EXAMPLE_MESSAGE_CHARS:
            msg = msg[:EXAMPLE_MESSAGE_CHARS] + "\n[... truncated ...]"
        out.append(Example(
            cve_id=r["cve_id"],
            severity=r["severity"],
            type=r["type"],
            sub_component=r["sub_component"],
            project=r["project"],
            commit_hash=r["commit_hash"],
            subject=r["subject"] or "",
            message_excerpt=msg,
        ))
        if len(out) >= k:
            break
    return out


def _query_pool(conn: sqlite3.Connection, component: str, sub_component: str | None,
                exclude_cve: str) -> list[sqlite3.Row]:
    """Pool of candidate examples ordered by sub-component-match preference,
    then most-recent-month first.

    Returns the joined fix_commit + cve rows; we don't have the full commit
    message in fix_commit, so the caller needs to reconstruct an excerpt from
    subject + bug_trailer when message body is unavailable.
    """
    # We don't store the full commit message in fix_commit (only subject), so
    # `raw_message` here is composed from subject + bug_trailer + author info as
    # a best-effort excerpt.
    base_sql = """
        SELECT c.cve_id, c.severity, c.type, c.sub_component, c.first_seen_month,
               fc.project, fc.commit_hash, fc.subject, fc.bug_trailer,
               fc.author_date,
               (COALESCE(fc.subject, '') ||
                CASE WHEN fc.bug_trailer IS NOT NULL THEN char(10) || 'Bug: ' || fc.bug_trailer ELSE '' END
               ) AS raw_message
        FROM cve c JOIN fix_commit fc ON fc.cve_id = c.cve_id
        WHERE c.bulletin_component = ?
          AND c.fix_state = 'confirmed'
          AND fc.source = 'bulletin-link'
          AND fc.subject IS NOT NULL
          AND c.cve_id != ?
    """

    if sub_component:
        # Order: sub_component-match first, then everything else, by month desc.
        rows = conn.execute(
            base_sql + """
            ORDER BY (CASE WHEN c.sub_component = ? THEN 0 ELSE 1 END),
                     c.first_seen_month DESC""",
            (component, exclude_cve, sub_component),
        ).fetchall()
    else:
        rows = conn.execute(
            base_sql + " ORDER BY c.first_seen_month DESC",
            (component, exclude_cve),
        ).fetchall()
    return rows
