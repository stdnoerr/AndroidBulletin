"""Persist a ``ParsedBulletin`` to the SQLite store.

Idempotent: re-running the same parsed bulletin against the same DB produces no
churn (rows are upserted on natural keys; references are deduped per
``bulletin_run``).
"""
from __future__ import annotations

import logging
import sqlite3

from absp.db import store
from absp.ingest.google_parser import ParsedBulletin
from absp.resolve.references import classify, derive_fix_state

log = logging.getLogger(__name__)


def persist(conn: sqlite3.Connection, bulletin: ParsedBulletin, *, bulletin_run_id: int) -> dict[str, int]:
    """Persist parsed bulletin rows. Returns counters for sanity checks."""
    n_cves = 0
    n_refs = 0
    for cve in bulletin.cves:
        classified = [classify(r) for r in cve.references]
        fix_state = derive_fix_state(classified, bulletin_section_h3=cve.bulletin_section_h3)

        store.upsert_cve(
            conn,
            cve_id=cve.cve_id,
            first_seen_month=bulletin.month,
            type=cve.type,
            severity=cve.severity,
            affected_versions=cve.affected_versions,
            bulletin_section=cve.bulletin_section,
            bulletin_component=cve.bulletin_section_h3,
            sub_component=cve.subcomponent,
            fix_state=fix_state,
        )
        n_cves += 1
        for cr in classified:
            store.upsert_cve_reference(
                conn,
                cve_id=cve.cve_id,
                ref_type=cr.ref_type,
                raw_text=cr.raw_text,
                bulletin_run_id=bulletin_run_id,
                buganizer_id=cr.buganizer_id,
                vendor_advisory_id=cr.vendor_advisory_id,
                url=cr.url,
                is_private=cr.is_private,
            )
            n_refs += 1

    conn.execute(
        "UPDATE bulletin_run SET parser_status = 'parsed', cve_count = ? WHERE id = ?",
        (n_cves, bulletin_run_id),
    )
    if bulletin.parser_warnings:
        log.warning("parser warnings for %s/%s: %s", bulletin.stream, bulletin.month,
                    "; ".join(bulletin.parser_warnings))

    return {"cves": n_cves, "references": n_refs, "warnings": len(bulletin.parser_warnings)}
