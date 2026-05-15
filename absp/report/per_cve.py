"""Per-CVE markdown reports.

One file per CVE under ``reports/YYYY-MM/CVE-XXXX-XXXX.md`` with all known
fields: bulletin row + references + fix commits + diff summary + LLM
classification + vendor advisory cross-links.

Used as the human-readable artifact for triage/disclosure work.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import sqlite3
from pathlib import Path

from absp.db import store

log = logging.getLogger(__name__)


def render_one(conn: sqlite3.Connection, cve_id: str) -> str | None:
    cve = conn.execute("SELECT * FROM cve WHERE cve_id = ?", (cve_id,)).fetchone()
    if cve is None:
        return None
    refs = conn.execute(
        "SELECT * FROM cve_reference WHERE cve_id = ? ORDER BY id", (cve_id,)
    ).fetchall()
    commits = conn.execute(
        "SELECT * FROM fix_commit WHERE cve_id = ? ORDER BY confidence DESC, author_date",
        (cve_id,),
    ).fetchall()
    classification = None
    try:
        classification = conn.execute(
            "SELECT * FROM cve_classification WHERE cve_id = ?", (cve_id,)
        ).fetchone()
    except sqlite3.OperationalError:
        # cve_classification is created lazily by `absp vuln-classify`; OK if absent.
        classification = None
    vendor = conn.execute(
        "SELECT * FROM vendor_advisory WHERE cve_id = ? ORDER BY id", (cve_id,)
    ).fetchall()

    lines: list[str] = []
    L = lines.append
    L(f"# {cve['cve_id']} — {cve['bulletin_component'] or 'unknown'}"
      f" / {cve['sub_component'] or '(unclassified)'}")
    L("")
    L(f"- **First seen in bulletin:** {cve['first_seen_month']}")
    L(f"- **Severity:** {cve['severity'] or 'unknown'}")
    L(f"- **Type:** {cve['type'] or 'unknown'}")
    L(f"- **Fix state:** `{cve['fix_state']}`")
    if cve["affected_versions"]:
        try:
            versions = ", ".join(json.loads(cve["affected_versions"]))
        except (TypeError, json.JSONDecodeError):
            versions = cve["affected_versions"]
        L(f"- **Affected AOSP versions:** {versions}")
    if cve["notes"]:
        L(f"- **Notes:** {cve['notes']}")
    L(f"- **Last updated:** {cve['updated_at']}")
    L("")

    if classification:
        L("## LLM classification")
        L("")
        L(f"- **Vuln type:** `{classification['vuln_type']}`")
        L(f"- **Trigger surface:** `{classification['trigger_surface']}`")
        L(f"- **Exploit primitive:** `{classification['exploit_primitive']}`")
        L(f"- **Confidence:** {classification['confidence']:.2f}  "
          f"({classification['model']} via {classification['backend']})")
        if classification["rationale"]:
            L("")
            L(f"> {classification['rationale']}")
        L("")

    if refs:
        L("## References")
        L("")
        for r in refs:
            marker = " 🔒" if r["is_private"] else ""
            url_part = f" → [{r['url']}]({r['url']})" if r["url"] else ""
            extra = ""
            if r["url_status"] and r["url_status"] != "unknown":
                extra = f" [`{r['url_status']}`]"
            L(f"- `{r['ref_type']}` {r['raw_text']}{marker}{url_part}{extra}")
        L("")

    if commits:
        L("## Fix commits")
        L("")
        for c in commits:
            files = []
            try:
                files = json.loads(c["files_changed"]) if c["files_changed"] else []
            except (TypeError, json.JSONDecodeError):
                pass
            diff_stat = ""
            if c["insertions"] is not None:
                diff_stat = f" (+{c['insertions']}/-{c['deletions']})"
            if "/" not in c["project"]:
                url = ""
            elif c["project"].startswith("clo/"):
                url = f"https://git.codelinaro.org/{c['project']}/-/commit/{c['commit_hash']}"
            else:
                url = f"https://android.googlesource.com/{c['project']}/+/{c['commit_hash']}"
            L(f"### [{c['project']}@{c['commit_hash'][:12]}]({url}){diff_stat}")
            L("")
            L(f"- *{c['subject'] or '(no subject)'}*")
            L(f"- **Source:** `{c['source']}`  **Confidence:** {c['confidence']:.2f}")
            if c["author_date"]:
                L(f"- **Authored:** {c['author_date']}")
            if c["bug_trailer"]:
                L(f"- **Bug:** {c['bug_trailer']}")
            if c["llm_model"]:
                L(f"- **LLM model:** {c['llm_model']}")
            if c["llm_rationale"]:
                L(f"  > {c['llm_rationale']}")
            if files:
                L("- **Files changed:**")
                for fp in files:
                    L(f"    - `{fp}`")
            L("")

    if vendor:
        L("## Vendor advisory cross-links")
        L("")
        L("| Vendor | Advisory ID | Severity | Tech area | Description |")
        L("|---|---|---|---|---|")
        for v in vendor:
            desc = (v["description"] or "")[:80].replace("|", "\\|").replace("\n", " ")
            L(f"| {v['vendor']} | {v['vendor_advisory_id'] or '-'} | "
              f"{v['severity'] or '-'} | {v['technology_area'] or '-'} | {desc} |")
        L("")

    L("---")
    L(f"_Generated {dt.datetime.now(dt.UTC).isoformat(timespec='seconds')}_")
    return "\n".join(lines)


def write_per_cve_reports(
    conn: sqlite3.Connection,
    *,
    output_root: Path = Path("reports"),
    only_confirmed: bool = True,
    cve_ids: list[str] | None = None,
) -> dict[str, int]:
    """Render markdown for every CVE matching the filter; return counts."""
    where = []
    params: list = []
    if only_confirmed:
        where.append("fix_state = 'confirmed'")
    if cve_ids:
        where.append(f"cve_id IN ({','.join(['?'] * len(cve_ids))})")
        params.extend(cve_ids)
    sql = "SELECT cve_id, first_seen_month FROM cve"
    if where:
        sql += " WHERE " + " AND ".join(where)
    rows = conn.execute(sql, params).fetchall()
    n_written = 0
    for r in rows:
        text = render_one(conn, r["cve_id"])
        if text is None:
            continue
        out_dir = output_root / r["first_seen_month"]
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{r['cve_id']}.md"
        out_path.write_text(text)
        n_written += 1
    return {"considered": len(rows), "written": n_written}
