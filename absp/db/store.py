"""SQLite store with idempotent upserts. Thin wrapper, no ORM."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = PKG_DIR / "schema.sql"
DEFAULT_DB_PATH = Path("data") / "absp.sqlite"


def _utcnow() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def connect(db_path: Path | str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    init_schema(conn)
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_PATH.read_text())
    _migrate_v1_url_status(conn)
    _migrate_v2_hunt_state_taxonomy(conn)
    _migrate_v3_candidate_evidence_json(conn)
    _migrate_v4_sink_source_sha256(conn)
    _migrate_v5_sink_class(conn)


def _migrate_v1_url_status(conn: sqlite3.Connection) -> None:
    """Add `url_status` to cve_reference for DBs created before the column existed."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(cve_reference)").fetchall()}
    if "url_status" not in cols:
        conn.execute(
            "ALTER TABLE cve_reference ADD COLUMN url_status TEXT NOT NULL DEFAULT 'unknown'"
        )


def _migrate_v3_candidate_evidence_json(conn: sqlite3.Connection) -> None:
    """Add `evidence_json` column to candidate for PoC spec + build outcome."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(candidate)").fetchall()}
    if "evidence_json" not in cols:
        conn.execute("ALTER TABLE candidate ADD COLUMN evidence_json TEXT")


def _migrate_v4_sink_source_sha256(conn: sqlite3.Connection) -> None:
    """Add `source_sha256` to sink for refresh-staleness detection. The column
    was added after the initial PR3 schema landed in some local DBs."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(sink)").fetchall()}
    if cols and "source_sha256" not in cols:
        conn.execute("ALTER TABLE sink ADD COLUMN source_sha256 TEXT")


def _migrate_v5_sink_class(conn: sqlite3.Connection) -> None:
    """Add `sink_class` column for the PR4.5 multi-catalog pivot.

    Existing rows backfill to 'file_uri' via the column DEFAULT. New
    catalogs (state_mutation in PR4.5, control_transfer in PR4.6) write
    rows with their class explicitly set.
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(sink)").fetchall()}
    if cols and "sink_class" not in cols:
        conn.execute(
            "ALTER TABLE sink ADD COLUMN sink_class TEXT NOT NULL DEFAULT 'file_uri'"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sink_sink_class ON sink(sink_class)")


def _migrate_v2_hunt_state_taxonomy(conn: sqlite3.Connection) -> None:
    """Rewrite any pre-existing candidate.state values from the old taxonomy
    (agree-real / agree-maybe / needs-review / agree-kill) to the new one
    (verified / repro-needed / triage-needed / dead). Idempotent."""
    rewrites = {
        "agree-real":   "repro-needed",
        "agree-maybe":  "triage-needed",
        "needs-review": "triage-needed",
        "agree-kill":   "dead",
    }
    for old, new in rewrites.items():
        conn.execute(
            "UPDATE candidate SET state = ?, last_updated = ? WHERE state = ?",
            (new, _utcnow(), old),
        )


# ---------------------------------------------------------------------------
# triage_event — write a row for every billable LLM call or state change.
# ---------------------------------------------------------------------------

# Per-1M-token pricing for `cost_usd` computation. Anthropic / OpenAI / LiteLLM
# proxy. Unknown models fall back to Sonnet-tier rates so cost is never NULL.
_PRICES_PER_MTOK: dict[str, tuple[float, float]] = {
    # Anthropic Claude
    "claude-opus-4-7":           (15.00, 75.00),
    "claude-opus-4-6":           (15.00, 75.00),
    "claude-opus-4-5":           (15.00, 75.00),
    "claude-sonnet-4-6":         (3.00, 15.00),
    "claude-sonnet-4-5":         (3.00, 15.00),
    "claude-sonnet-4-5-20250929": (3.00, 15.00),
    "claude-haiku-4-5":          (1.00, 5.00),
    "claude-haiku-4-5@20251001": (1.00, 5.00),
    "claude-3-5-haiku-20241022": (1.00, 5.00),
    # OpenAI
    "gpt-5":           (10.00, 30.00),
    "gpt-5-mini":      (2.00, 8.00),
    "gpt-4.1":         (5.00, 20.00),
    "gpt-4.1-mini":    (1.00, 4.00),
    "gpt-4.1-nano":    (0.20, 0.80),
}
_DEFAULT_PRICE = (3.00, 15.00)


def _normalize_model(model: str | None) -> str | None:
    """Strip routing prefixes (litellm `anthropic/`, vertex_ai/) and `@snapshot`
    suffixes when the bare name exists in the price table."""
    if not model:
        return None
    m = model.strip()
    if "/" in m:
        m = m.split("/", 1)[-1]
    if m in _PRICES_PER_MTOK:
        return m
    base = m.split("@", 1)[0]
    if base in _PRICES_PER_MTOK:
        return base
    return m


def estimate_cost_usd(model: str | None, tokens_in: int | None, tokens_out: int | None) -> float | None:
    if not model or (tokens_in is None and tokens_out is None):
        return None
    n_in = tokens_in or 0
    n_out = tokens_out or 0
    in_price, out_price = _PRICES_PER_MTOK.get(_normalize_model(model), _DEFAULT_PRICE)
    return round((n_in * in_price + n_out * out_price) / 1_000_000, 6)


def record_triage_event(
    conn: sqlite3.Connection,
    *,
    action: str,
    candidate_id: int | None = None,
    model: str | None = None,
    tokens_in: int | None = None,
    tokens_out: int | None = None,
    cost_usd: float | None = None,
    extra: dict | None = None,
    ts: str | None = None,
) -> int:
    """Insert one triage_event row. Computes cost_usd from PRICES if not given."""
    if cost_usd is None:
        cost_usd = estimate_cost_usd(model, tokens_in, tokens_out)
    extra_str = json.dumps(extra) if extra else None
    cur = conn.execute(
        """INSERT INTO triage_event
           (candidate_id, action, ts, model, tokens_in, tokens_out, cost_usd, extra_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (candidate_id, action, ts or _utcnow(),
         model, tokens_in, tokens_out, cost_usd, extra_str),
    )
    return int(cur.lastrowid)


# ---------------------------------------------------------------------------
# candidate — one row per static-analysis finding
# ---------------------------------------------------------------------------

HUNT_STATES = ("verified", "repro-needed", "triage-needed", "dead")


def upsert_candidate(
    conn: sqlite3.Connection,
    *,
    query_id: str,
    source: str,
    file_path: str,
    line: int,
    state: str = "triage-needed",
    source_bucket: str | None = None,
    end_line: int | None = None,
    aware_verdict: str | None = None,
    blind_verdict: str | None = None,
    aware_reason: str | None = None,
    blind_reason: str | None = None,
    message: str | None = None,
) -> int:
    """Insert or update on (query_id, file_path, line). Returns candidate id."""
    if state not in HUNT_STATES:
        raise ValueError(f"unknown candidate state: {state!r} (want {HUNT_STATES})")
    now = _utcnow()
    existing = conn.execute(
        "SELECT id FROM candidate WHERE query_id = ? AND file_path = ? AND line = ?",
        (query_id, file_path, line),
    ).fetchone()
    if existing is not None:
        conn.execute(
            """UPDATE candidate SET
                 source         = ?,
                 source_bucket  = COALESCE(?, source_bucket),
                 end_line       = COALESCE(?, end_line),
                 state          = ?,
                 aware_verdict  = COALESCE(?, aware_verdict),
                 blind_verdict  = COALESCE(?, blind_verdict),
                 aware_reason   = COALESCE(?, aware_reason),
                 blind_reason   = COALESCE(?, blind_reason),
                 message        = COALESCE(?, message),
                 last_updated   = ?
               WHERE id = ?""",
            (source, source_bucket, end_line, state,
             aware_verdict, blind_verdict, aware_reason, blind_reason, message,
             now, existing["id"]),
        )
        return int(existing["id"])
    cur = conn.execute(
        """INSERT INTO candidate
           (query_id, source, source_bucket, file_path, line, end_line, state,
            aware_verdict, blind_verdict, aware_reason, blind_reason, message,
            first_seen, last_updated)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (query_id, source, source_bucket, file_path, line, end_line, state,
         aware_verdict, blind_verdict, aware_reason, blind_reason, message, now, now),
    )
    return int(cur.lastrowid)


def set_candidate_evidence(
    conn: sqlite3.Connection, candidate_id: int, evidence: dict,
) -> None:
    """Overwrite the candidate's evidence_json with the JSON dump of `evidence`."""
    conn.execute(
        "UPDATE candidate SET evidence_json = ?, last_updated = ? WHERE id = ?",
        (json.dumps(evidence), _utcnow(), candidate_id),
    )


def set_candidate_state(
    conn: sqlite3.Connection, candidate_id: int, state: str,
    prev_state: str | None = None,
) -> None:
    if state not in HUNT_STATES:
        raise ValueError(f"unknown candidate state: {state!r}")
    conn.execute(
        "UPDATE candidate SET state = ?, last_updated = ? WHERE id = ?",
        (state, _utcnow(), candidate_id),
    )
    record_triage_event(
        conn,
        action="state-change",
        candidate_id=candidate_id,
        extra={"prev_state": prev_state, "new_state": state},
    )


# ---------------------------------------------------------------------------
# bulletin_run
# ---------------------------------------------------------------------------

def upsert_bulletin_run(
    conn: sqlite3.Connection,
    *,
    month: str,
    stream: str,
    url: str,
    html_sha256: str,
    parser_status: str = "pending",
    cve_count: int = 0,
    notes: str | None = None,
) -> int:
    """Insert or return existing run id. Same (month, stream, html_sha256) is idempotent."""
    row = conn.execute(
        "SELECT id FROM bulletin_run WHERE month = ? AND stream = ? AND html_sha256 = ?",
        (month, stream, html_sha256),
    ).fetchone()
    if row is not None:
        if parser_status != "pending" or cve_count:
            conn.execute(
                "UPDATE bulletin_run SET parser_status = ?, cve_count = ?, notes = COALESCE(?, notes) WHERE id = ?",
                (parser_status, cve_count, notes, row["id"]),
            )
        return int(row["id"])
    cur = conn.execute(
        """INSERT INTO bulletin_run (month, stream, url, fetched_at, html_sha256, parser_status, cve_count, notes)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (month, stream, url, _utcnow(), html_sha256, parser_status, cve_count, notes),
    )
    return int(cur.lastrowid)


def latest_bulletin_run(conn: sqlite3.Connection, *, month: str, stream: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM bulletin_run WHERE month = ? AND stream = ? ORDER BY fetched_at DESC LIMIT 1",
        (month, stream),
    ).fetchone()


# ---------------------------------------------------------------------------
# cve
# ---------------------------------------------------------------------------

def upsert_cve(
    conn: sqlite3.Connection,
    *,
    cve_id: str,
    first_seen_month: str,
    type: str | None = None,
    severity: str | None = None,
    affected_versions: list[str] | None = None,
    bulletin_section: str | None = None,
    bulletin_component: str | None = None,
    sub_component: str | None = None,
    fix_state: str | None = None,
    notes: str | None = None,
) -> None:
    """Insert if missing, otherwise patch nullable fields and keep first_seen_month earliest."""
    affected_json = json.dumps(affected_versions) if affected_versions is not None else None
    existing = conn.execute("SELECT * FROM cve WHERE cve_id = ?", (cve_id,)).fetchone()
    now = _utcnow()
    if existing is None:
        conn.execute(
            """INSERT INTO cve (cve_id, first_seen_month, type, severity, affected_versions,
                                bulletin_section, bulletin_component, sub_component, fix_state, notes, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, 'pending'), ?, ?)""",
            (cve_id, first_seen_month, type, severity, affected_json,
             bulletin_section, bulletin_component, sub_component, fix_state, notes, now),
        )
        return

    earliest = min(existing["first_seen_month"], first_seen_month)
    conn.execute(
        """UPDATE cve SET
              first_seen_month  = ?,
              type              = COALESCE(?, type),
              severity          = COALESCE(?, severity),
              affected_versions = COALESCE(?, affected_versions),
              bulletin_section  = COALESCE(?, bulletin_section),
              bulletin_component= COALESCE(?, bulletin_component),
              sub_component     = COALESCE(?, sub_component),
              fix_state         = COALESCE(?, fix_state),
              notes             = COALESCE(?, notes),
              updated_at        = ?
           WHERE cve_id = ?""",
        (earliest, type, severity, affected_json,
         bulletin_section, bulletin_component, sub_component, fix_state, notes, now, cve_id),
    )


def set_fix_state(conn: sqlite3.Connection, cve_id: str, fix_state: str) -> None:
    conn.execute(
        "UPDATE cve SET fix_state = ?, updated_at = ? WHERE cve_id = ?",
        (fix_state, _utcnow(), cve_id),
    )


# ---------------------------------------------------------------------------
# cve_reference
# ---------------------------------------------------------------------------

def upsert_cve_reference(
    conn: sqlite3.Connection,
    *,
    cve_id: str,
    ref_type: str,
    raw_text: str,
    bulletin_run_id: int,
    buganizer_id: str | None = None,
    vendor_advisory_id: str | None = None,
    url: str | None = None,
    is_private: bool = False,
) -> None:
    conn.execute(
        """INSERT OR IGNORE INTO cve_reference
           (cve_id, ref_type, raw_text, buganizer_id, vendor_advisory_id, url, is_private, bulletin_run_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (cve_id, ref_type, raw_text, buganizer_id, vendor_advisory_id, url, int(is_private), bulletin_run_id),
    )


# ---------------------------------------------------------------------------
# fix_commit
# ---------------------------------------------------------------------------

def upsert_fix_commit(
    conn: sqlite3.Connection,
    *,
    cve_id: str,
    source: str,
    confidence: float,
    project: str,
    commit_hash: str,
    subject: str | None = None,
    bug_trailer: str | None = None,
    author_name: str | None = None,
    author_email: str | None = None,
    author_date: str | None = None,
    files_changed: list[str] | None = None,
    insertions: int | None = None,
    deletions: int | None = None,
    llm_model: str | None = None,
    llm_rationale: str | None = None,
) -> None:
    files_json = json.dumps(files_changed) if files_changed is not None else None
    conn.execute(
        """INSERT INTO fix_commit
           (cve_id, source, confidence, project, commit_hash, subject, bug_trailer,
            author_name, author_email, author_date, files_changed, insertions, deletions,
            llm_model, llm_rationale, fetched_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(cve_id, project, commit_hash) DO UPDATE SET
             source        = excluded.source,
             confidence    = MAX(fix_commit.confidence, excluded.confidence),
             subject       = COALESCE(excluded.subject, fix_commit.subject),
             bug_trailer   = COALESCE(excluded.bug_trailer, fix_commit.bug_trailer),
             author_name   = COALESCE(excluded.author_name, fix_commit.author_name),
             author_email  = COALESCE(excluded.author_email, fix_commit.author_email),
             author_date   = COALESCE(excluded.author_date, fix_commit.author_date),
             files_changed = COALESCE(excluded.files_changed, fix_commit.files_changed),
             insertions    = COALESCE(excluded.insertions, fix_commit.insertions),
             deletions     = COALESCE(excluded.deletions, fix_commit.deletions),
             llm_model     = COALESCE(excluded.llm_model, fix_commit.llm_model),
             llm_rationale = COALESCE(excluded.llm_rationale, fix_commit.llm_rationale),
             fetched_at    = excluded.fetched_at""",
        (cve_id, source, confidence, project, commit_hash, subject, bug_trailer,
         author_name, author_email, author_date, files_json, insertions, deletions,
         llm_model, llm_rationale, _utcnow()),
    )


# ---------------------------------------------------------------------------
# vendor_advisory
# ---------------------------------------------------------------------------

def upsert_vendor_advisory(
    conn: sqlite3.Connection,
    *,
    vendor: str,
    bulletin_run_id: int,
    cve_id: str | None = None,
    vendor_advisory_id: str | None = None,
    affected_versions: list[str] | None = None,
    fixed_version: str | None = None,
    severity: str | None = None,
    technology_area: str | None = None,
    description: str | None = None,
) -> None:
    affected_json = json.dumps(affected_versions) if affected_versions is not None else None
    # When multiple parser tables touch the same CVE (summary + detail rows in
    # MediaTek/Qualcomm bulletins), prefer the row with more info. Match on
    # the most-canonical natural key and merge.
    if cve_id is not None and vendor_advisory_id is None:
        existing = conn.execute(
            """SELECT id, severity, technology_area, description FROM vendor_advisory
               WHERE vendor = ? AND cve_id = ? AND vendor_advisory_id IS NULL
                 AND bulletin_run_id = ?""",
            (vendor, cve_id, bulletin_run_id),
        ).fetchone()
        if existing is not None:
            new_sev = severity or existing["severity"]
            new_area = technology_area or existing["technology_area"]
            new_desc = description or existing["description"]
            conn.execute(
                """UPDATE vendor_advisory SET severity=?, technology_area=?, description=?,
                                              affected_versions=COALESCE(?, affected_versions),
                                              fixed_version=COALESCE(?, fixed_version)
                   WHERE id = ?""",
                (new_sev, new_area, new_desc, affected_json, fixed_version, existing["id"]),
            )
            return
    conn.execute(
        """INSERT OR IGNORE INTO vendor_advisory
           (cve_id, vendor, vendor_advisory_id, affected_versions, fixed_version,
            severity, technology_area, description, bulletin_run_id)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (cve_id, vendor, vendor_advisory_id, affected_json, fixed_version,
         severity, technology_area, description, bulletin_run_id),
    )


# ---------------------------------------------------------------------------
# device_patch_level
# ---------------------------------------------------------------------------

def upsert_device_patch_level(
    conn: sqlite3.Connection,
    *,
    device: str,
    spl: str,
    manifest_path: str | None = None,
    build_fingerprint: str | None = None,
    android_version: str | None = None,
) -> None:
    conn.execute(
        """INSERT INTO device_patch_level (device, spl, manifest_path, build_fingerprint, android_version, last_updated)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(device) DO UPDATE SET
             spl = excluded.spl,
             manifest_path = COALESCE(excluded.manifest_path, device_patch_level.manifest_path),
             build_fingerprint = COALESCE(excluded.build_fingerprint, device_patch_level.build_fingerprint),
             android_version = COALESCE(excluded.android_version, device_patch_level.android_version),
             last_updated = excluded.last_updated""",
        (device, spl, manifest_path, build_fingerprint, android_version, _utcnow()),
    )


# ---------------------------------------------------------------------------
# sink — static-analysis sink catalog (PR3)
# ---------------------------------------------------------------------------

SINK_CLASSES = (
    "file_uri",        # PR3 — path/URI injection (Q1)
    "state_mutation",  # PR4.5 — privileged state writes (SM1/SM2/SM3)
    "control_transfer",  # PR4.6 (planned)
    "info_disclosure",   # deferred
)

# Sink types per class. Maintained as a union for validation; the
# class-specific subset is enforced at sweep emit-time, not at upsert.
SINK_TYPES = (
    # file_uri (PR3)
    "new_File",
    "path_resolve",
    "paths_get",
    "file_input_stream",
    "parcel_fd_open",
    "content_provider_open_file",
    "binder_stub_reaches_sink",
    # state_mutation (PR4.5)
    "appops_set_mode",
    "settings_put",
    "package_state_write",
    "notification_policy_write",
    "device_policy_write",
    "runtime_perm_write",
    # control_transfer (PR4.6)
    "input_transfer",
    "input_injection",
    "activity_start",
    "pending_intent_override",
    "process_kill",
    "user_switch",
    "broadcast_as_user",
)

# Trust-check enums per class. Union for the same validation reasons.
TRUST_CHECKS = (
    # file_uri (PR3)
    "enforceCallingPermission",
    "checkCallingUriPermission",
    "clearCallingIdentity_block",
    "assertCallerIsOwnerRootOrVerifier",
    "hasSystemUid",
    # state_mutation (PR4.5) — gate idioms transcribed from the 5
    # verified calibration patches.
    "enforceCallingPermission_provider_3arg",  # CVE-2024-43089
    "enforceCallingOrSelfPermission",
    "checkCallingPermission",
    "checkPermission_3arg",                    # CVE-2024-34738
    "enforce_permission_annotation",
    "checkGrantUriPermission",                 # CVE-2024-31319
    "enforceCallingPackage",                   # CVE-2023-40105
    "enforceShellOrRootPermission",
    "enforceNotIsolatedCaller",                # CVE-2023-21117
    # control_transfer (PR4.6) — gate idioms transcribed from the
    # 5 verified calibration patches. `checkPermission_3arg` and
    # `enforce_permission_annotation` are reused from the SM enum above.
    "caller_uid_equality",                     # CVE-2025-0097
    "propagates_caller_identity",              # CVE-2025-0097, 25-48627
    "named_caller_predicate",                  # CVE-2023-20918, 23-21266
    "isCore_or_isSystemApp",                   # CVE-2023-21266 composite
    # universal
    "none_found",
    "other",
)


def upsert_sink(
    conn: sqlite3.Connection,
    *,
    file: str,
    function: str,
    lineno: int,
    sink_type: str,
    trust_check: str,
    untrusted_params: list[str],
    confidence: str,
    reasoning: str | None,
    aosp_tag: str | None,
    source_sha256: str | None,
    sink_class: str = "file_uri",
) -> int:
    """Insert-or-update on (file, function, lineno, sink_type). Returns row id.

    sink_class defaults to 'file_uri' for backward compatibility — callers
    that don't pass it land in the original PR3 catalog. PR4.5+ callers
    pass it explicitly.
    """
    if sink_type not in SINK_TYPES:
        raise ValueError(f"unknown sink_type {sink_type!r}")
    if trust_check not in TRUST_CHECKS:
        raise ValueError(f"unknown trust_check {trust_check!r}")
    if confidence not in ("low", "medium", "high"):
        raise ValueError(f"unknown confidence {confidence!r}")
    if sink_class not in SINK_CLASSES:
        raise ValueError(f"unknown sink_class {sink_class!r}")
    now = _utcnow()
    params_json = json.dumps(untrusted_params or [])
    existing = conn.execute(
        """SELECT id FROM sink
           WHERE file = ? AND function = ? AND lineno = ? AND sink_type = ?""",
        (file, function, lineno, sink_type),
    ).fetchone()
    if existing is not None:
        conn.execute(
            """UPDATE sink SET
                 sink_class       = ?,
                 trust_check      = ?,
                 untrusted_params = ?,
                 confidence       = ?,
                 reasoning        = ?,
                 aosp_tag         = COALESCE(?, aosp_tag),
                 source_sha256    = ?,
                 last_seen_ts     = ?
               WHERE id = ?""",
            (sink_class, trust_check, params_json, confidence, reasoning,
             aosp_tag, source_sha256, now, existing["id"]),
        )
        return int(existing["id"])
    cur = conn.execute(
        """INSERT INTO sink
             (file, function, lineno, sink_class, sink_type, trust_check,
              untrusted_params, confidence, reasoning, aosp_tag,
              source_sha256, last_seen_ts)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (file, function, lineno, sink_class, sink_type, trust_check,
         params_json, confidence, reasoning, aosp_tag, source_sha256, now),
    )
    return int(cur.lastrowid)


def iter_sinks_by_class(conn: sqlite3.Connection,
                        sink_class: str) -> list[sqlite3.Row]:
    """Return every sink row of a given class, ordered for stable JSON."""
    return conn.execute(
        "SELECT * FROM sink WHERE sink_class = ? ORDER BY file, lineno, sink_type",
        (sink_class,),
    ).fetchall()


def iter_sinks(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Return every sink row, ordered for stable JSON output."""
    return conn.execute(
        "SELECT * FROM sink ORDER BY file, lineno, sink_type"
    ).fetchall()


def get_sinks_for_file(
    conn: sqlite3.Connection, file: str,
) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sink WHERE file = ? ORDER BY lineno, sink_type",
        (file,),
    ).fetchall()


def delete_sinks_for_file(
    conn: sqlite3.Connection, file: str,
) -> int:
    """Drop all sink rows for a file (used by refresh when re-classifying)."""
    cur = conn.execute("DELETE FROM sink WHERE file = ?", (file,))
    return cur.rowcount
