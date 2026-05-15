"""LLM-driven vulnerability classifier for confirmed fix commits.

Given a CVE record (bulletin metadata + NVD enrichment) and the diff of its
fix commit(s), call Claude to label:

- ``vuln_type`` — UAF / OOB-read / OOB-write / NPE / race / integer-overflow /
  logic / auth-bypass / input-validation / etc. Aligned with CWE families.
- ``trigger_surface`` — how untrusted input reaches the bug (binder API /
  parser / IOCTL / sysfs / network / file format / IPC / WebView / ...).
- ``exploit_primitive`` — what the bug enables: info-leak, arbitrary-write,
  arbitrary-read, type-confusion, code-exec, dos.
- ``confidence`` — 0..1.

Persists to a new ``cve_classification`` table; idempotent on re-run.

Backend dispatch follows the same dual-path as ``fixfinder.llm``:
ANTHROPIC_API_KEY → SDK; else `claude --print` fallback.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from absp.fixfinder import llm as ff_llm
from absp.inspect import extract as inspect_extract
from absp.resolve import gitiles, nvd

log = logging.getLogger(__name__)


_CLASSIFY_SYSTEM_PROMPT = """You classify Android security fix commits.

Given a CVE record and one or more fix-commit diffs, output a structured JSON
classification. You are NOT picking the right commit — the user has already
identified it. You are labeling the bug class.

HARD RULES:
1. Output JSON ONLY matching the schema in the user message. No markdown.
2. Use canonical labels (see schema). If you can't tell, use "unknown" — never
   invent labels.
3. Cite specific evidence from the diff in your `rationale`: function names,
   added bounds checks, removed/added free() calls, validation predicates.
4. Reject the temptation to over-classify. A small one-line `if (x == NULL)` is
   NPE / null-deref, not "race" — don't pattern-match on subject text alone.
"""


_VULN_TYPES = (
    "UAF", "OOB-read", "OOB-write", "NPE", "race", "integer-overflow",
    "integer-underflow", "type-confusion", "logic", "auth-bypass",
    "input-validation", "info-leak", "memory-leak", "double-free", "unknown",
)
_TRIGGER_SURFACES = (
    "binder", "parser", "ioctl", "sysfs", "network", "file-format",
    "ipc", "webview", "intent", "permission-check", "media-codec",
    "shared-memory", "kernel-api", "hal", "modem", "tee", "boot",
    "unknown",
)
_EXPLOIT_PRIMITIVES = (
    "info-leak", "arbitrary-write", "arbitrary-read", "type-confusion",
    "code-exec", "dos", "auth-bypass", "permission-escalation",
    "sandbox-escape", "unknown",
)


@dataclass(slots=True)
class CVEClassification:
    cve_id: str
    vuln_type: str
    trigger_surface: str
    exploit_primitive: str
    confidence: float
    rationale: str
    model: str
    backend: str


def classify_cves(
    conn: sqlite3.Connection,
    *,
    cve_ids: list[str] | None = None,
    model: str = ff_llm.DEFAULT_MODEL,
    backend: str | None = None,
    concurrency: int = ff_llm.DEFAULT_LLM_CONCURRENCY,
    only_unclassified: bool = True,
) -> dict[str, int]:
    """Classify confirmed CVEs. Targets the union of:
    - confirmed CVEs with at least one fix_commit
    - and (when ``only_unclassified``) no existing cve_classification row.
    """
    _ensure_schema(conn)
    backend = backend or ff_llm.detect_backend(model)
    if backend == ff_llm.BACKEND_NONE:
        log.warning("classify: no LLM backend available; skipping")
        return {"considered": 0, "classified": 0}

    rows = _eligible_cves(conn, cve_ids=cve_ids, only_unclassified=only_unclassified)
    if not rows:
        return {"considered": 0, "classified": 0}
    log.info("classify: %d CVEs via %s backend (concurrency=%d)",
             len(rows), backend, concurrency)

    work_items = []
    for r in rows:
        item = _build_work_item(conn, r)
        if item is not None:
            work_items.append(item)

    n_classified = 0
    client = ff_llm._build_client(backend)
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
        futures = {ex.submit(_classify_one, client, backend, item, model): item["cve_id"]
                   for item in work_items}
        for fut in as_completed(futures):
            cve_id = futures[fut]
            try:
                cls = fut.result()
            except Exception as e:  # noqa: BLE001
                log.warning("classify failed for %s: %s", cve_id, e)
                continue
            if cls is None:
                continue
            # Persist each classification immediately so a long batch isn't lost
            # to a SQLite lock or crash partway through.
            try:
                conn.execute(
                    """INSERT INTO cve_classification
                       (cve_id, vuln_type, trigger_surface, exploit_primitive,
                        confidence, rationale, model, backend, classified_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
                       ON CONFLICT(cve_id) DO UPDATE SET
                         vuln_type = excluded.vuln_type,
                         trigger_surface = excluded.trigger_surface,
                         exploit_primitive = excluded.exploit_primitive,
                         confidence = excluded.confidence,
                         rationale = excluded.rationale,
                         model = excluded.model,
                         backend = excluded.backend,
                         classified_at = excluded.classified_at""",
                    (cls.cve_id, cls.vuln_type, cls.trigger_surface, cls.exploit_primitive,
                     cls.confidence, cls.rationale, cls.model, cls.backend),
                )
                n_classified += 1
            except sqlite3.OperationalError as e:
                log.warning("classify: db write contention for %s: %s", cls.cve_id, e)

    return {"considered": len(work_items), "classified": n_classified}


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS cve_classification (
            cve_id TEXT PRIMARY KEY REFERENCES cve(cve_id) ON DELETE CASCADE,
            vuln_type TEXT NOT NULL,
            trigger_surface TEXT NOT NULL,
            exploit_primitive TEXT NOT NULL,
            confidence REAL NOT NULL,
            rationale TEXT,
            model TEXT,
            backend TEXT,
            classified_at TEXT NOT NULL
        )"""
    )


def _eligible_cves(conn: sqlite3.Connection, *, cve_ids: list[str] | None,
                   only_unclassified: bool) -> list[sqlite3.Row]:
    base = """SELECT c.cve_id, c.type, c.severity, c.bulletin_component, c.sub_component,
                     c.affected_versions, c.first_seen_month
              FROM cve c
              WHERE c.fix_state = 'confirmed'
                AND EXISTS (SELECT 1 FROM fix_commit fc WHERE fc.cve_id = c.cve_id)"""
    params: list = []
    if only_unclassified:
        base += " AND NOT EXISTS (SELECT 1 FROM cve_classification cc WHERE cc.cve_id = c.cve_id)"
    if cve_ids:
        ph = ",".join(["?"] * len(cve_ids))
        base += f" AND c.cve_id IN ({ph})"
        params.extend(cve_ids)
    return conn.execute(base, params).fetchall()


def _build_work_item(conn: sqlite3.Connection, cve_row: sqlite3.Row) -> dict | None:
    cve_id = cve_row["cve_id"]
    # Get up to 2 fix commits' diffs (more is wasteful — backports are identical).
    commits = conn.execute(
        """SELECT project, commit_hash, subject, files_changed, insertions, deletions
           FROM fix_commit WHERE cve_id = ?
           ORDER BY (insertions + COALESCE(deletions, 0)) DESC LIMIT 2""",
        (cve_id,),
    ).fetchall()
    if not commits:
        return None
    diffs: list[dict] = []
    for c in commits:
        project = c["project"]
        sha = c["commit_hash"]
        try:
            if project.startswith("clo/"):
                # CodeLinaro / GitLab — different URL shape and no Gitiles JSON.
                from absp.resolve import codelinaro
                patch = codelinaro.fetch_patch_text(project, sha)
            else:
                ref = gitiles.GitilesRef(host="android.googlesource.com",
                                          project=project, sha=sha)
                patch = inspect_extract.fetch_patch(ref)
        except Exception as e:  # noqa: BLE001
            log.debug("classify: failed to fetch patch for %s: %s", cve_id, e)
            patch = ""
        # Cap diff size — even big fixes rarely need >8KB of context for classification.
        if len(patch) > 8000:
            patch = patch[:8000] + "\n[... truncated ...]"
        diffs.append({
            "project": c["project"],
            "commit_hash": c["commit_hash"],
            "subject": c["subject"],
            "files_changed": json.loads(c["files_changed"]) if c["files_changed"] else [],
            "diff": patch,
        })
    nvd_rec = nvd.fetch_record(cve_id, allow_network=True)
    return {
        "cve_id": cve_id,
        "type": cve_row["type"],
        "severity": cve_row["severity"],
        "bulletin_component": cve_row["bulletin_component"],
        "sub_component": cve_row["sub_component"],
        "first_seen_month": cve_row["first_seen_month"],
        "nvd_description": nvd_rec.description if nvd_rec else None,
        "nvd_cwe_ids": nvd_rec.cwe_ids if nvd_rec else [],
        "diffs": diffs,
    }


def _classify_one(client, backend: str, item: dict, model: str) -> CVEClassification | None:
    user_msg = _build_user_message(item)
    try:
        if backend == ff_llm.BACKEND_API:
            text, in_t, out_t = ff_llm._call_api(client, system=_CLASSIFY_SYSTEM_PROMPT,
                                       user=user_msg, model=model)
        elif backend == ff_llm.BACKEND_OPENAI:
            text, in_t, out_t = ff_llm._call_openai(client, system=_CLASSIFY_SYSTEM_PROMPT,
                                          user=user_msg, model=model)
        elif backend == ff_llm.BACKEND_KIMI:
            text, in_t, out_t = ff_llm._call_kimi(client, system=_CLASSIFY_SYSTEM_PROMPT,
                                        user=user_msg, model=model)
        elif backend == ff_llm.BACKEND_CLAUDE_CLI:
            text, in_t, out_t = ff_llm._call_claude_cli(system=_CLASSIFY_SYSTEM_PROMPT,
                                              user=user_msg, model=model)
        else:
            return None
    except Exception as e:  # noqa: BLE001
        log.warning("classify LLM call failed for %s: %s", item["cve_id"], e)
        return None

    # triage_event accounting — best-effort.
    try:
        from absp.db import store
        conn = store.connect()
        store.record_triage_event(
            conn,
            action="llm-classify",
            model=model,
            tokens_in=in_t,
            tokens_out=out_t,
            extra={"backend": backend, "cve_id": item.get("cve_id")},
        )
    except Exception as e:
        log.debug("triage_event write failed in classify: %s", e)

    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        log.warning("classify: non-JSON response for %s: %r", item["cve_id"], text[:200])
        return None
    return CVEClassification(
        cve_id=item["cve_id"],
        vuln_type=_normalize(data.get("vuln_type", "unknown"), _VULN_TYPES),
        trigger_surface=_normalize(data.get("trigger_surface", "unknown"), _TRIGGER_SURFACES),
        exploit_primitive=_normalize(data.get("exploit_primitive", "unknown"), _EXPLOIT_PRIMITIVES),
        confidence=float(data.get("confidence", 0.0)),
        rationale=str(data.get("rationale", ""))[:1000],
        model=model, backend=backend,
    )


def _normalize(label: str, allowed: tuple[str, ...]) -> str:
    label = (label or "").strip()
    if label in allowed:
        return label
    # Case-insensitive match
    low = label.lower()
    for v in allowed:
        if v.lower() == low:
            return v
    return "unknown"


def _build_user_message(item: dict) -> str:
    schema = {
        "vuln_type": f"one of {list(_VULN_TYPES)}",
        "trigger_surface": f"one of {list(_TRIGGER_SURFACES)}",
        "exploit_primitive": f"one of {list(_EXPLOIT_PRIMITIVES)}",
        "confidence": "float in [0, 1]",
        "rationale": "1-3 sentences citing specific evidence from the diff",
    }
    block = {
        "cve_id": item["cve_id"],
        "type": item["type"],
        "severity": item["severity"],
        "bulletin_component": item["bulletin_component"],
        "sub_component": item["sub_component"],
        "first_seen_month": item["first_seen_month"],
    }
    if item.get("nvd_description"):
        block["nvd_description"] = item["nvd_description"]
    if item.get("nvd_cwe_ids"):
        block["nvd_cwe_ids"] = item["nvd_cwe_ids"]
    return (
        f"CVE record:\n{json.dumps(block, indent=2)}\n\n"
        f"Fix commit diffs (truncated to 8KB each):\n"
        f"{json.dumps(item['diffs'], indent=2)}\n\n"
        f"Output schema (return JSON only matching this shape):\n{json.dumps(schema, indent=2)}"
    )
