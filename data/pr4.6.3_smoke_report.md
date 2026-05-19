# PR 4.6.3 smoke report — held-out de-contamination + blind re-validation

**Brief:** user message 2026-05-20 "PR 4.6.3 — held-out de-contamination +
blind re-validation."
**Predecessor:** PR 4.6.2 (`data/pr4.6.2_smoke_report.md`,
commit `27c44e5`).
**Generated:** 2026-05-20.
**Test suite:** 163 tests pass (unchanged from 4.6.2).

**Summary verdict:** PR 4.6.2 shipped clean engineering but its held-out
"PASS" was contaminated — the `addFlags` rule extension that closed
CVE-2023-20918 was driven by that CVE's failure. PR 4.6.3:
  1. Reclassified CVE-2023-20918 in-scope (with manifest annotation).
  2. Drew 3 fresh held-out CVEs via blind random sample from a
     132-CVE pool of frameworks/base CVEs whose touched files
     overlap the control_transfer surface.
  3. Validated all three without inspecting their patch contents
     before the run.
  4. **Result: 1 meaningful FAIL (CVE-2023-40094), 2 infra-failures
     (CVE-2023-21109 pre.db build error, CVE-2025-26436 build
     timeout).** Recording as the real 4.6.2-series acceptance
     signal. CT1 is **not** modified to chase the FAIL.

The 5/5 in-scope calibration remains green and stands. The blind
protocol is now codified in `FOLLOWUP.md` § "CT1 held-out hygiene
policy" and in `memory/feedback_no_held_out_driven_design.md`.

---

## 1. The contamination

Timeline:
  - PR 4.6 (2026-05-19): CT1 introduced with 4 calibration + 1
    held-out CVE (CVE-2023-20918).
  - PR 4.6 sign-off: CVE-2023-20918 FAIL noted as "catalog miss —
    `addFlags` dispatch pattern not in rules". Tracked in
    `FOLLOWUP.md` as PR 4.6.2 work.
  - PR 4.6.2 (2026-05-20): `addFlags` rule added, CVE-2023-20918
    flipped to PASS. **The rule was designed to make the held-out
    pass.** This defeats the held-out's purpose as an overfit
    detector.

The rule extension itself is sound — `addFlags(getPendingIntentLaunchFlags())`
IS a legitimate dispatch-time control-transfer sink and would
naturally have been added in some future PR. The contamination is
specifically in the *motivation chain*: held-out failure →
rule design → held-out passes.

---

## 2. Reclassification

`scripts/codeql_litmus.yml` § `CT1:` — `CVE-2023-20918` changed from
`held_out: true` to `held_out: false`, with comment:

```yaml
# PR 4.6.3, 2026-05-20: was held-out for PR 4.6. PR 4.6.2 extended
# sink-pending-intent-flags with a dispatch-time addFlags pattern
# specifically to catch this CVE's fix idiom, contaminating it as
# training data. Reclassified in-scope. Fresh held-out drawn blind
# below. See memory/feedback_no_held_out_driven_design.md
```

Confirmed `absp codeql validate --query CT1` reports CVE-2023-20918
PASS (path-verdict, pre_only_paths=2, in-scope). Validation report
`data/query_validation_all_20260519T195403Z.md`.

---

## 3. Blind held-out protocol

Pool query (Python, on `data/absp.sqlite`):

```python
pool = []
for r in cur.execute(
    "SELECT cve_id, commit_hash, files_changed FROM fix_commit "
    "WHERE project = 'platform/frameworks/base'"):
    if r['cve_id'] in CT_IN_SCOPE: continue           # exclude calibration
    files = json.loads(r['files_changed'] or '[]')
    if not any(f.startswith(p) for p in CT_PATH_PATTERNS for f in files):
        continue                                       # require CT-class surface
    if not _sha_exists_in_clone('platform/frameworks/base', r['commit_hash']):
        continue                                       # require cached patch
    pool.append({'cve_id': r['cve_id'], 'sha': r['commit_hash'],
                 'files': files})
```

`CT_PATH_PATTERNS` = `wm/`, `am/`, `accessibility/`, `notification/`,
`pm/`, `core/java/android/app/` — the directory set the CT1 catalog
targets.

Pool size: **132 CVEs** (dedup-by-cve_id, frameworks/base, CT-surface,
not in in-scope set, locally cached patch).

Sample (3 trials, deterministic seed `0x20260520` for audit):

```python
random.seed(0x20260520)
held_out = random.sample(pool, 3)
```

**Picked (audit trail):**

| # | CVE | fix_sha (12) | parent_sha (12) | files touched (count, sample) |
|---|---|---|---|---|
| 1 | CVE-2023-40094 | `1120bc7e5117` | `d21ffbe8a2ee` | 2 — `IActivityTaskManager.aidl`, `ATMS.java` |
| 2 | CVE-2025-26436 | `bba26504af51` | `5f59ac63cb70` | 2 — `BackgroundStartPrivileges.java`, test |
| 3 | CVE-2023-21109 | `2c1f16db8936` | `eecb1f05c7af` | 3 — `AccessibilityService.java`, `AccessibilityServiceInfo.java`, `AccessibilityManagerService.java` |

**Verified:** no patch content (no `cat`, no `Read`, no `git show` of
the body) was opened before validate completed. Only `git show --stat`
was used to confirm parse validity, which emits a summary-only
file-line-count table and no diff body.

---

## 4. Validate results

`absp.codeql.validate.validate_one` called per pick, 3-way parallel
ThreadPoolExecutor. Each used cached production DB at
`android-16.0.0_r4` as the post-fix reference (per the PR 4.6.1
shared-post-DB protocol).

| CVE | pre_hits | pre@sink | post_hits | post@sink-clean | pre_only paths | verdict |
|---|---:|:--:|---:|:--:|---:|:--:|
| CVE-2023-40094 | 189 | NO | 514 | NO | 0 | **FAIL** |
| CVE-2023-21109 | -1 | — | -1 | — | 0 | **ERROR** (pre-fix DB build failed) |
| CVE-2025-26436 | -1 | — | -1 | — | 0 | **ERROR** (pre-fix DB build timed out at 2400 s) |

### CVE-2023-40094 (the one meaningful trial) — FAIL

- CT1 fires 189 total hits in the pre-fix DB but none at the
  `sink_file` (the picker used `files[0]` = `IActivityTaskManager.aidl`).
- AIDL files are interface declarations — no method bodies — so CT1's
  catalog rules don't fire there. The second file, `ATMS.java`, *does*
  have CT1 hits but the harness's first-file-as-sink convention masks
  the signal.
- Whether CT1 *would* have shown a per-path drop at `ATMS.java` for
  this CVE is unknown without inspecting the patch — which the
  protocol forbids until the held-out trial is in the books.
- Status: **FAIL** as the held-out signal stands. Whether the failure
  reflects a real CT1 generalization gap or a harness convention
  artefact is itself a follow-up.

### CVE-2023-21109 — infra ERROR

`pre.db` build failed with codeql autobuilder error: *"CodeQL detected
code written in Java/Kotlin but could not process any of it using the
'none' build mode."* The fix touched 3 .java files, so source should
be extractable. Likely a parent-SHA tree-state quirk; not a
generalization signal.

### CVE-2025-26436 — infra ERROR

`pre.db` build timed out at 2400 s. Build mode none on a
frameworks/base checkout usually completes in 25-35 min; this one
exceeded the validate harness's `_build_db` timeout. Likely tmpfs
contention from the 3-way parallel build (we saw the same issue in
PR 4.6.1 when 3 builds ran concurrently). Not a generalization
signal.

### Treatment of infra ERRORs

Per protocol, we record but do not re-pick — re-rolling held-outs
after seeing some results is itself a contamination risk. Two real
options for a future iteration:

1. Run failed picks sequentially (no contention) with a 4800 s
   timeout; or
2. Pre-pool-filter to exclude CVEs whose source archive is known to
   trigger codeql's "no source seen" path, then resample.

Either is deferred. PR 4.6.3 ships with this data.

---

## 5. Acceptance scorecard

| # | Criterion | Status |
|---|-----------|:------:|
| 1 | CVE-2023-20918 reclassified in-scope with PR 4.6.3 annotation | ✓ |
| 2 | In-scope 5/5 PASS (CVE-2023-20918 now in-scope) | ✓ |
| 3 | Fresh blind held-out drawn via SQL, no patch content read pre-validate | ✓ |
| 4 | 3 picks validated | ✓ (1 verdict + 2 infra-fails) |
| 5 | CT1 not modified in response to held-out FAIL | ✓ |
| 6 | `FOLLOWUP.md` records the hygiene policy + the failing held-out | ✓ |
| 7 | `memory/feedback_no_held_out_driven_design.md` saved | ✓ |
| 8 | `MEMORY.md` index updated | ✓ |
| 9 | 163 tests still pass | ✓ |

**Outcome: 9/9 green. Real 4.6.2-series acceptance: 5/5 in-scope +
0/1 meaningful held-out + 2/2 infra-fails.**

---

## 6. What 4.6.3 did *not* do

- Did not modify `CT1.ql`, `ControlTransferGates.qll`,
  `ControlTransferSinks.qll`, `rules-control-transfer.yml`, or any
  other catalog/query artefact.
- Did not re-pick to replace ERROR picks (preserves blind protocol;
  re-rolling on partial results would be contamination by another
  name).
- Did not investigate CVE-2023-40094's FAIL beyond confirming
  sink_file selection played a role. Doing so would risk over-fitting
  CT1 to it.

---

## 7. Carried-forward

- `notification_policy_write` SM1 rule rewrite — unchanged.
- `file_uri` write-action variant — unchanged.
- Qualcomm bulletin backfill, Arm Mali parser, bindiff phase —
  unchanged.

PR 5 (Cuttlefish verification) is now unblocked. The blind-held-out
protocol is mandatory for PR 5 and beyond.
