---
name: reference-androidbulletin-paths
description: "Key file locations for the AndroidBulletin pipeline — briefs, smoke reports, calibration manifest, cached patches"
metadata: 
  node_type: memory
  type: reference
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

Repo root: `/home/stdnoerr/VR/AndroidBulletin/`

**Briefs (gitignored, handoff to implementation agent):**
- `absp/sinks/.briefs/` — sink-class catalog briefs
- `absp/codeql/.briefs/` — query briefs

**Smoke reports (agent writes after each PR):**
- `data/pr<N>_smoke_report.md` (e.g. `data/pr4.5_smoke_report.md`, `data/pr4.6_smoke_report.md`)

**Calibration manifest:**
- `scripts/codeql_litmus.yml` — per-query calibration CVE lists (Q1:, SM1:, CT1:, ...). Failing CVEs stay with `# expected: FAIL` comments pointing to FOLLOWUP items.

**Followup tracker:**
- `FOLLOWUP.md` at repo root — deferred gaps with concrete repair actions

**Cached patches (source of truth for + lines):**
- `data/manifest_cache/patches/android.googlesource.com/platform/<project>/<sha>.patch`
- ~968 patches cached as of PR 4.6
- Always grep `^[+-]` to read fix evidence before claiming a gate idiom

**CodeQL DBs:**
- `data/codeql/android-16.0.0_r4` — production AOSP DB
- `data/codeql/cve_<CVE>_{pre,post}/` — per-CVE calibration DBs (mostly cached; post-fix uses shared production DB per PR 4.6 harness refactor)

**SARIFs (validate output):**
- `data/calibration_scratch/sarif_<cve>_<phase>_<query>.sarif`

**SQLite source of truth:**
- `data/absp.sqlite` — tables: cve, fix_commit, cve_classification, sink (with `sink_class` column post-PR-4.5), candidate, triage_event; view: cve_file_class

**Original delivery plan:**
- `/home/stdnoerr/.claude/plans/i-want-your-help-giggly-island.md` — original M1-M9 spec; predates multi-catalog pivot
