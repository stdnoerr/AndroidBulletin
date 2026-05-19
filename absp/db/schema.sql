-- Android Security Bulletin pipeline schema.
-- All tables are idempotent-friendly: ingest re-runs upsert on natural keys.

CREATE TABLE IF NOT EXISTS bulletin_run (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  month         TEXT    NOT NULL,                 -- 'YYYY-MM-01'
  stream        TEXT    NOT NULL,                 -- 'android' | 'pixel' | 'samsung' | 'qualcomm' | 'mediatek' | 'arm'
  url           TEXT    NOT NULL,
  fetched_at    TEXT    NOT NULL,                 -- ISO-8601 UTC
  html_sha256   TEXT    NOT NULL,                 -- detect silent amendments
  parser_status TEXT    NOT NULL DEFAULT 'pending', -- 'pending' | 'parsed' | 'failed'
  cve_count     INTEGER NOT NULL DEFAULT 0,
  notes         TEXT,
  UNIQUE(month, stream, html_sha256)
);

CREATE INDEX IF NOT EXISTS idx_bulletin_run_month_stream ON bulletin_run(month, stream);

CREATE TABLE IF NOT EXISTS cve (
  cve_id              TEXT PRIMARY KEY,           -- 'CVE-YYYY-NNNNN'
  first_seen_month    TEXT NOT NULL,              -- 'YYYY-MM-01'
  type                TEXT,                       -- 'RCE' | 'EoP' | 'ID' | 'DoS' | 'N/A'
  severity            TEXT,                       -- 'Critical' | 'High' | 'Moderate' | 'Low'
  affected_versions   TEXT,                       -- JSON array, e.g. ["12","13","14","15"]
  bulletin_section    TEXT,                       -- raw section heading from the bulletin
  bulletin_component  TEXT,                       -- raw component column when present
  sub_component       TEXT,                       -- derived (Stage 3)
  fix_state           TEXT NOT NULL DEFAULT 'pending',
                                                  -- 'pending' | 'candidate' | 'confirmed' | 'vendor-closed' | 'linux-upstream'
  notes               TEXT,
  updated_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cve_month ON cve(first_seen_month);
CREATE INDEX IF NOT EXISTS idx_cve_fix_state ON cve(fix_state);

CREATE TABLE IF NOT EXISTS cve_reference (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id            TEXT    NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  ref_type          TEXT    NOT NULL,             -- 'aosp-commit' | 'private-buganizer'
                                                  -- | 'vendor-qc' | 'vendor-mtk' | 'vendor-sams' | 'vendor-arm'
                                                  -- | 'linux' | 'gerrit' | 'unknown'
  raw_text          TEXT    NOT NULL,             -- e.g. 'A-274058082*'
  buganizer_id      TEXT,                         -- '274058082' parsed from A-XXXX
  vendor_advisory_id TEXT,                        -- 'SMR-2025-04-1', 'QC-CR-1234567', etc.
  url               TEXT,                         -- when the bulletin links one
  is_private        INTEGER NOT NULL DEFAULT 0,   -- 1 when '*' suffix present
  url_status        TEXT NOT NULL DEFAULT 'unknown', -- 'unknown' | 'ok' | 'stale-recovered' | 'stale'
  bulletin_run_id   INTEGER NOT NULL REFERENCES bulletin_run(id),
  UNIQUE(cve_id, ref_type, raw_text, bulletin_run_id)
);

CREATE INDEX IF NOT EXISTS idx_cve_ref_cve ON cve_reference(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_ref_buganizer ON cve_reference(buganizer_id) WHERE buganizer_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS fix_commit (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id          TEXT    NOT NULL REFERENCES cve(cve_id) ON DELETE CASCADE,
  source          TEXT    NOT NULL,               -- 'bulletin-link' | 'security-tag-diff' | 'llm-rerank' | 'manual'
  confidence      REAL    NOT NULL,               -- 0.0-1.0
  project         TEXT    NOT NULL,               -- 'platform/frameworks/av'
  commit_hash     TEXT    NOT NULL,               -- 40-char SHA-1
  subject         TEXT,
  bug_trailer     TEXT,                           -- value of `Bug:` git trailer
  author_name     TEXT,
  author_email    TEXT,
  author_date     TEXT,                           -- ISO-8601
  files_changed   TEXT,                           -- JSON array of paths
  insertions      INTEGER,
  deletions       INTEGER,
  llm_model       TEXT,                           -- record model+version when LLM-ranked
  llm_rationale   TEXT,
  fetched_at      TEXT NOT NULL,
  UNIQUE(cve_id, project, commit_hash)
);

CREATE INDEX IF NOT EXISTS idx_fix_commit_cve ON fix_commit(cve_id);
CREATE INDEX IF NOT EXISTS idx_fix_commit_project ON fix_commit(project);

CREATE TABLE IF NOT EXISTS vendor_advisory (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id              TEXT,                       -- nullable: vendor-only IDs
  vendor              TEXT NOT NULL,              -- 'samsung' | 'qualcomm' | 'mediatek' | 'arm'
  vendor_advisory_id  TEXT,                       -- e.g. 'SMR-2025-04-1'
  affected_versions   TEXT,                       -- JSON array (chipsets / driver versions / firmware)
  fixed_version       TEXT,
  severity            TEXT,
  technology_area     TEXT,                       -- 'Graphics' | 'Modem' | 'Bootloader' | etc.
  description         TEXT,
  bulletin_run_id     INTEGER NOT NULL REFERENCES bulletin_run(id),
  UNIQUE(vendor, vendor_advisory_id, cve_id, bulletin_run_id)
);

CREATE INDEX IF NOT EXISTS idx_vendor_adv_cve ON vendor_advisory(cve_id) WHERE cve_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vendor_adv_vendor ON vendor_advisory(vendor);

CREATE TABLE IF NOT EXISTS device_patch_level (
  device          TEXT PRIMARY KEY,               -- 'pixel7' | 'a34_5g'
  spl             TEXT NOT NULL,                  -- '2025-10-05'
  manifest_path   TEXT,                           -- path to device's properties.txt
  build_fingerprint TEXT,
  android_version TEXT,
  last_updated    TEXT NOT NULL
);

-- ---------------------------------------------------------------------------
-- Hunt-loop persistent state (added 2026-05-07 in the pivot to runtime-verified
-- discovery). `candidate` holds one row per static-analysis finding across the
-- whole hunt; `triage_event` holds every action taken on it (LLM classify,
-- runtime PoC attempt, manual triage, etc.).
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS candidate (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  query_id      TEXT    NOT NULL,                 -- 'P1' | 'E3' | 'java/toctou-race-condition' | etc.
  source        TEXT    NOT NULL,                 -- 'corpus' | 'external' | 'stock' | 'semgrep'
  source_bucket TEXT,                             -- 'Framework / PackageManager' (corpus queries only)
  file_path     TEXT    NOT NULL,                 -- engine-reported path, prefixes intact
  line          INTEGER NOT NULL,
  end_line      INTEGER,
  state         TEXT    NOT NULL DEFAULT 'triage-needed',
                                                  -- 'verified' (runtime-confirmed bug)
                                                  -- 'repro-needed' (LLM thinks real; PoC pending)
                                                  -- 'triage-needed' (ambiguous or maybe; human review)
                                                  -- 'dead' (FP)
  aware_verdict TEXT,                             -- 'real' | 'maybe' | 'kill' (last seen)
  blind_verdict TEXT,
  aware_reason  TEXT,
  blind_reason  TEXT,
  message       TEXT,                             -- analyzer message at finding
  evidence_json TEXT,                             -- PoC spec + last build/run outcome (JSON)
  first_seen    TEXT NOT NULL,
  last_updated  TEXT NOT NULL,
  UNIQUE(query_id, file_path, line)
);

CREATE INDEX IF NOT EXISTS idx_candidate_state ON candidate(state);
CREATE INDEX IF NOT EXISTS idx_candidate_file ON candidate(file_path);

CREATE TABLE IF NOT EXISTS triage_event (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  candidate_id  INTEGER REFERENCES candidate(id) ON DELETE CASCADE,
                                                  -- nullable: classification, fixfinder runs don't tie to a candidate
  action        TEXT    NOT NULL,                 -- 'llm-classify' | 'llm-fp-aware' | 'llm-fp-blind'
                                                  -- | 'llm-fixfinder' | 'state-change' | 'manual'
  ts            TEXT    NOT NULL,                 -- ISO-8601 UTC
  model         TEXT,                             -- when LLM-initiated
  tokens_in     INTEGER,
  tokens_out    INTEGER,
  cost_usd      REAL,                             -- computed from PRICES table at emit time
  extra_json    TEXT                              -- free-form context (prev_state, prompt_hash, etc.)
);

CREATE INDEX IF NOT EXISTS idx_triage_event_ts ON triage_event(ts);
CREATE INDEX IF NOT EXISTS idx_triage_event_candidate ON triage_event(candidate_id);
CREATE INDEX IF NOT EXISTS idx_triage_event_action ON triage_event(action);
CREATE INDEX IF NOT EXISTS idx_triage_event_model ON triage_event(model);

-- ---------------------------------------------------------------------------
-- Sink catalog (added 2026-05-15 for PR3). One row per static sink callsite
-- discovered by absp.sinks.sweep — typically `new File($_, $X)`,
-- `ContentProvider#openFile`, `@Binder.Stub` methods that reach a file/URI
-- sink, etc. Stage A is semgrep-driven; Stage B is an LLM trust-context
-- classifier (records `trust_check` + `untrusted_params`).
--
-- Used by PR4's query bank to scope hunts at the *target set* level
-- (instead of re-discovering sinks per query). `data/sinks.json` is the
-- on-disk mirror that CodeQL queries consume.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sink (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  file              TEXT    NOT NULL,                 -- repo-relative path
  function          TEXT    NOT NULL,                 -- enclosing-method name only
  lineno            INTEGER NOT NULL,                 -- 1-based line of the sink callsite
  sink_class        TEXT    NOT NULL DEFAULT 'file_uri',
                                                      -- bug-class catalog: 'file_uri' | 'state_mutation'
                                                      -- | 'control_transfer' (PR4.6) | 'info_disclosure' (deferred)
                                                      -- Added 2026-05-16 per the multi-catalog pivot.
  sink_type         TEXT    NOT NULL,                 -- class-specific sink kind
  trust_check       TEXT    NOT NULL,                 -- class-specific trust-check enum
  untrusted_params  TEXT    NOT NULL DEFAULT '[]',    -- JSON array of param names
  confidence        TEXT    NOT NULL,                 -- 'low' | 'medium' | 'high'
  reasoning         TEXT,                             -- one-line LLM rationale (<=30 words)
  aosp_tag          TEXT,                             -- e.g. 'android-16.0.0_r4'; tags the sweep build
  source_sha256     TEXT,                             -- sha256 of the source file at sweep time
  last_seen_ts      TEXT    NOT NULL,                 -- ISO-8601 UTC
  -- Unique by (file, function, lineno, sink_type) — sink_type is already
  -- class-distinguishing (no overlap between class-specific enums), so
  -- adding sink_class to the unique key would be redundant.
  UNIQUE(file, function, lineno, sink_type)
);

CREATE INDEX IF NOT EXISTS idx_sink_file_function ON sink(file, function);
CREATE INDEX IF NOT EXISTS idx_sink_sink_type ON sink(sink_type);
CREATE INDEX IF NOT EXISTS idx_sink_trust_check ON sink(trust_check);
-- idx_sink_sink_class is created by _migrate_v5_sink_class after the
-- column lands, to avoid CREATE INDEX failing on legacy DBs whose table
-- predates the column.

-- ---------------------------------------------------------------------------
-- De-dup view: project (cve_id, file_path, vuln_type, fix_date, severity,
-- fix_aosp_tag) by expanding fix_commit.files_changed JSON arrays and joining
-- the classifier output. Drives absp.dedup.lookup().
-- ---------------------------------------------------------------------------

-- The view definition is stable since the v2 schema. Use IF NOT EXISTS so
-- concurrent `store.connect()` calls (e.g. from a multi-threaded batch
-- runner) don't race during `executescript`. If the view definition needs
-- to change, add a dedicated migration step in store.py to drop+recreate.
CREATE VIEW IF NOT EXISTS cve_file_class AS
SELECT
  c.cve_id                                      AS cve_id,
  fc.commit_hash                                AS fix_commit_sha,
  COALESCE(fc.author_date, c.first_seen_month)  AS fix_date,
  c.severity                                    AS severity,
  cc.vuln_type                                  AS vuln_type,
  -- closest published bulletin tag; not a true git tag but useful for display
  'android-security-' ||
    substr(c.first_seen_month, 1, 7)            AS fix_aosp_tag,
  je.value                                      AS file_path
FROM cve c
JOIN fix_commit fc          ON fc.cve_id = c.cve_id
LEFT JOIN cve_classification cc ON cc.cve_id = c.cve_id
JOIN json_each(fc.files_changed) je
WHERE fc.files_changed IS NOT NULL;
