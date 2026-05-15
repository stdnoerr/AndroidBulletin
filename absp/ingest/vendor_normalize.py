"""Persist parsed vendor bulletins to the ``vendor_advisory`` table.

Idempotent: re-running the same parsed input upserts on the natural key
``(vendor, vendor_advisory_id, cve_id, bulletin_run_id)`` so multiple parses
of the same source page don't duplicate rows.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from typing import Iterable

from absp.db import store
from absp.ingest.mediatek_parser import ParsedVendorBulletin, VendorAdvisory

log = logging.getLogger(__name__)


def persist(conn: sqlite3.Connection, bulletin: ParsedVendorBulletin, *,
            bulletin_run_id: int) -> dict[str, int]:
    n_total = 0
    n_with_cve = 0
    for adv in bulletin.advisories:
        store.upsert_vendor_advisory(
            conn,
            vendor=adv.vendor,
            bulletin_run_id=bulletin_run_id,
            cve_id=adv.cve_id,
            vendor_advisory_id=adv.vendor_advisory_id,
            affected_versions=adv.affected_versions if adv.affected_versions else None,
            fixed_version=adv.fixed_version,
            severity=adv.severity,
            technology_area=adv.technology_area,
            description=adv.description,
        )
        n_total += 1
        if adv.cve_id:
            n_with_cve += 1

    if bulletin.parser_warnings:
        log.warning("vendor parser warnings (%s/%s): %s",
                    bulletin.vendor, bulletin.month,
                    "; ".join(bulletin.parser_warnings[:3]))

    conn.execute(
        "UPDATE bulletin_run SET parser_status = 'parsed', cve_count = ? WHERE id = ?",
        (n_with_cve, bulletin_run_id),
    )
    return {"advisories": n_total, "with_cve_id": n_with_cve,
             "warnings": len(bulletin.parser_warnings)}
