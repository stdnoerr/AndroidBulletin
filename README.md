# absp — Android Security Bulletin pipeline

Per-CVE fix recovery and classification for monthly Android security bulletins.
For each CVE in the Google bulletin (and selected vendor streams), `absp`
produces a structured record of: bulletin metadata, public fix commits
(recovered from AOSP / Android-common-kernel / CodeLinaro / Samsung etc. when
only a private buganizer ref is given), an LLM vuln-type classification of
each fix, and a per-device markdown report cross-referencing the device's
`ro.build.version.security_patch` against open CVEs.

The output feeds Android-VR-style device recon: identify unpatched, reachable
CVEs in components actually present on a Pixel 7 / Galaxy A34 / etc.

## Pipeline stages

```
INGEST     6 streams      → raw HTML snapshot + parsed per-CVE rows
                            (google: android, pixel; vendor: samsung, qualcomm,
                             mediatek, arm — arm not yet implemented)
CLASSIFY   references     → typed (aosp-commit | private-A | vendor-{qc,mtk,...} |
                            linux | gerrit)
FETCH      public commits → Gitiles + CodeLinaro metadata (project, hash, files,
                            subject, Bug: trailer)
MAP        commit paths   → component / sub-component (curated prefix table +
                            3-way join)
FIX-FINDER private-A CVEs → candidate commits via local-clone Bug:-trailer search
                            + LLM rerank for ambiguous cases
INSPECT    fix commits    → deterministic diff summary + LLM vuln-type classifier
REPORT     all of above   → per-CVE + per-device markdown
```

SQLite (`data/absp.sqlite`) is the source of truth. Every stage is idempotent
on a `fix_state` enum (`pending` / `candidate` / `confirmed` / `vendor-closed`
/ `linux-upstream`).

## Setup

```sh
python -m venv .venv && source .venv/bin/activate
pip install -e .[dev]
playwright install chromium    # only needed for Qualcomm bulletins
cp .env.example .env           # add API keys for LLM passes (see below)
```

LLM-backend env vars (any subset works — backend dispatched by model name):

| backend | env var | model name pattern |
| --- | --- | --- |
| Anthropic | `ANTHROPIC_API_KEY` | `claude-*` (default `claude-sonnet-4-6`) |
| OpenAI | `OPENAI_API_KEY` | `gpt-*`, `o1*`, `o3*`, `o4*` |
| Moonshot/Kimi | `MOONSHOT_API_KEY` (or `KIMI_API_KEY`) | `kimi-*`, `moonshot-*` |
| Claude CLI | (uses logged-in `claude` CLI) | fallback when no key set |

`.env` is auto-loaded at CLI entry (`absp/cli.py`).

## Quick start

```sh
# Ingest one month for a single stream:
absp ingest --month 2026-04 --streams android,pixel

# Or run the full monthly pipeline (ingest → resolve → fixfinder → inspect →
# classify → vuln-classify → report-cves):
absp pipeline --month 2026-04

# Per-device open-CVE reports:
absp report-all
```

`scripts/monthly.sh` is a cron-ready wrapper that ingests this month + last
month, refreshes local clones, runs the full pipeline, and emits all reports.
Pair with `scripts/refresh_manifest.sh` weekly to keep the local clones fresh
(`absp clone-repos --update`).

## CLI commands

| command | purpose |
| --- | --- |
| `ingest --month YYYY-MM --streams ...` | Fetch + parse + persist a bulletin month |
| `resolve` | Resolve aosp-commit refs (Gitiles + CodeLinaro) → fix_commit rows |
| `fixfinder` | Recover private-buganizer CVEs via local-clone Bug:-trailer search |
| `inspect` | Fetch + parse diffs for fix_commits lacking insertion/deletion counts |
| `classify` | Apply path-prefix component map to every CVE with ≥1 fix_commit |
| `vuln-classify [--model claude-sonnet-4-6]` | LLM classify confirmed CVEs |
| `report-cves` | Render per-CVE markdown under `reports/YYYY-MM/CVE-XXXX-XXXX.md` |
| `report --device <name>` | Render one device's open-CVE list |
| `report-all` | Render reports for every device profile |
| `clone-repos [--update]` | Clone or update bare blobless mirrors used by fixfinder |
| `pipeline --month YYYY-MM` | All of the above for one month |
| `stats` | DB content summary |
| `doctor` | DB integrity / anomaly checks |

## Database schema (highlights)

```
bulletin_run         one row per (month, stream, html_sha256) ingestion
cve                  PK; bulletin metadata + fix_state enum
cve_reference        every reference in the bulletin's "Refs" column
fix_commit           recovered fix commits — Gitiles or CodeLinaro
cve_classification   LLM vuln_type / trigger_surface / exploit_primitive
vendor_advisory      cross-stream advisory rows (samsung, qualcomm, mediatek)
device_patch_level   per-device SPL for cross-reference reports
```

Full DDL: `absp/db/schema.sql`.

## Parser-stream caveats

| stream | source | format | known fragility |
| --- | --- | --- | --- |
| **android** | source.android.com | static HTML | Google reformats ~yearly; parser is header-text-driven so survives most refactors. Frozen fixtures pin behavior. |
| **pixel** | source.android.com/.../pixel | static HTML | Same as android. |
| **samsung** | security.samsungmobile.com | static HTML, indexed | SMR-* IDs may be missing on some rows; parser tolerates. |
| **mediatek** | corp.mediatek.com | static HTML, per-month URL | Severity column is mandatory; "Affected Chipsets" is comma-split into `affected_versions`. |
| **qualcomm** | docs.qualcomm.com | **JS-rendered (React SPA)** | Requires Playwright. Parser checks for `Public ID` header to detect un-hydrated pages. CDN IP-rate-limits aggressively — bulk backfill from one IP fails. |
| **arm** | developer.arm.com Mali GPU advisories | rolling page (not monthly) | **Parser not yet implemented.** |

## Local-clone fix-finder

`absp fixfinder` walks `data/clones/<project>.git` (bare blobless mirrors) for
commits whose `Bug:` trailer matches a private buganizer ID from the bulletin.
This bypasses Gitiles and is the primary source of private-CVE recovery.

`absp clone-repos --update` keeps the mirrors fresh. Disk budget is enforced
via `--max-disk-gb` (default 80 GB). The `kernel/common` clone alone is ~2.5 GB.

**Caveat — kernel CVE join keys.** ALSA-style cherry-picks carry the bulletin's
`Bug: <buganizer-id>` trailer faithfully (recovery: deterministic). io_uring
cherry-picks carry only `Change-Id` + an upstream Linux SHA, no buganizer
trailer (recovery: bulletin-link only — fix-finder can't help).

## CodeLinaro recovery

Qualcomm open-source kernel/audio/camera/WLAN fixes live at `git.codelinaro.org`
(GitLab), not Gitiles. `absp/resolve/codelinaro.py` fetches the GitLab `.patch`
endpoint to populate `fix_commit` rows. Without it, ~20% of Qualcomm CVEs were
flagged `confirmed` but had zero fix commits. `clo/`-prefixed projects route
through this path automatically in `classify` + `inspect`.

## LLM rate-limit handling

All LLM call paths in `absp/fixfinder/llm.py` (`_call_api`, `_call_openai`,
`_call_kimi`) wrap through `_retry_with_backoff` — honors server `retry-after`
when present, else exponential backoff with jitter, up to 6 attempts. Anthropic
tier-1 enforces 30k input-tokens/min on `claude-sonnet-4-6`; `--llm-concurrency
2` is the safe default. OpenAI / Moonshot tolerate 4-6.

## Tests

```sh
pytest tests/                  # 27 currently passing
```

Frozen HTML fixtures under `tests/fixtures/<stream>/<YYYY-MM-01>.html`. To add
a new fixture, snapshot the raw bulletin HTML, drop it in, and pin expected
counts in the corresponding `tests/test_<stream>_parser.py`.

## Out of scope

- **Bindiff phase** — vendor-blob differential analysis on OTA images (Pixel
  factory, Samsung firmware). Planned separately.
- **Arm Mali parser** — deferred.
- **"Fixed on device" claims** — never made. Device cross-reference is one-way
  (open CVEs only); a CVE missing from a device report does NOT mean it's fixed
  on that device.
