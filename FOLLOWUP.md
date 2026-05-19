# FOLLOWUP — known gaps & deferred work

Tracking items deferred out of PRs that shipped. Each entry: where the gap
came from, what the symptom is, and the smallest concrete action that closes
it. Keep this file short; move items to a PR brief when they get scheduled.

---

## CT1 held-out hygiene policy

**Source:** PR 4.6.3, 2026-05-20.

Held-out CVEs in `scripts/codeql_litmus.yml` are overfit detectors.
**Rule, catalog, or query modifications that target a held-out CVE
are not permitted.** PR 4.6.2 violated this when the
`sink-pending-intent-flags` `addFlags` extension was driven by held-out
CVE-2023-20918's failure; the rule extension is independently correct
but the held-out result became contaminated. PR 4.6.3 reclassified
that CVE in-scope and drew a fresh held-out via blind SQL sampling.

**Protocol** (codified in
`memory/feedback_no_held_out_driven_design.md`):

1. Pool query: `fix_commit` rows in scope whose touched files match
   the catalog's target directories, excluding all in-scope CVEs,
   with the patch cached locally (`git cat-file -e <sha>` returns 0
   under `GIT_NO_LAZY_FETCH=1`).
2. Random sample (`random.sample(pool, 3)` — 3 trials for rate, not
   single binary). Seeded for auditable reproducibility.
3. **Do not** open / `cat` / Read held-out patch files before
   `validate` completes. Read pre-pick is permitted only to confirm
   the patch parses (`git show --stat`, line count > 0).
4. Whatever the held-out verdicts are, that is the acceptance signal.
   Failures are recorded as generalization gaps in this file; they
   may inform a *future* PR's design only after the failing CVE has
   been reclassified in-scope AND a fresh held-out drawn for that PR.

PR 4.6.3 baseline: 3 picks blind, 1 meaningful FAIL (CVE-2023-40094 —
catalog miss for IActivityTaskManager.aidl + ATMS surface that CT1
doesn't reach via the current sink rules), 2 infra-failures
(CVE-2023-21109 pre.db build error, CVE-2025-26436 build timeout at
2400 s). Generalization gap acknowledged; CT1 is **not** modified to
chase the FAIL.

---

## `notification_policy_write` rule needs service-side rewrite

**Source:** PR 4.5 sign-off, 2026-05-19.

**Symptom:** `rules-state-mutation.yml` rule `sink-notification-policy` (lines
~92-103 of brief, current rule body in `absp/sinks/rules-state-mutation.yml`)
targets **consumer-side** `NotificationManager.set*` / `add*ZenRule` patterns.
Stage A sweep on android-16.0.0_r4 returns **0 catalog rows** in
`sink_type='notification_policy_write'`. The actual AOSP trust boundary for
this state class lives **below** the consumer API surface, in
`NotificationManagerService` and its helpers:

- `mZenModeHelper.setManualZenMode(...)`
- `mZenModeHelper.addAutomaticZenRule(...)` (service-side, not the public stub)
- `mZenModeHelper.updateAutomaticZenRule(...)`
- `mZenModeHelper.removeAutomaticZenRule(...)`
- `mRankingHelper.setNotificationListenerAccessGranted(...)`
- `mRankingHelper.setBubblesAllowed(...)` etc.

**Calibration consequence:** CVE-2024-31319 (NMS zen-access mutation, fix
`3cc021bf608f`) cannot be caught by SM1 as currently scoped. Dropped from the
SM1 calibration set in `scripts/codeql_litmus.yml` on 2026-05-19 until the
rule is rewritten. Re-add once the rule covers the service-side surface and
the sweep produces catalog rows for it.

**Concrete action:**
1. Replace the consumer patterns in `sink-notification-policy` with
   service-side patterns: `$X.setManualZenMode(...)`,
   `$X.addAutomaticZenRule(...)` *constrained to call sites inside
   NotificationManagerService.java*, etc. Patterns like `pattern-inside:
   class NotificationManagerService { ... }` work in semgrep.
2. Re-run `absp sinks build --sink-class=state_mutation`. Expect ~40-60 new
   rows in `sink_type='notification_policy_write'`, bringing total catalog
   to ~150-180 (currently 107).
3. Re-add CVE-2024-31319 to `SM1:` in `scripts/codeql_litmus.yml` and re-run
   `absp codeql validate --sink-class state_mutation`.
4. Verify pre/post diff produces a function-level drop in NMS.java for the
   CVE.

**Effort:** ~half-day, including the validate re-run.

---

## file_uri write-action variant (PR 4.x candidate)

**Source:** PR 4.5 sign-off, 2026-05-19. Originally misclassified
CVE-2024-43089 as state_mutation during the brief revision; on inspection it
is a file_uri rename surface — `ContentProvider.update()` calling a rename
helper that operates on a caller-controlled URI without a 3-arg
`enforceCallingPermission(uri, extras, true)` gate.

**Symptom:** Q1 catches **read-side** file_uri sinks (open / new File). The
**write/mutate-side** variants — rename, delete, copyTo — are out of scope
for Q1's source predicate and are not currently caught by any query.

**Concrete action:** Draft a Q1.c (or a sibling Q1-write query) whose source
predicate is the file_uri write-action surface in `ContentProvider`
subclasses (`call`, `update`, `delete`, `rename`, `openTypedAssetFile`)
reaching a `new File` / `File.rename` / `Files.move` sink without an
`enforceCallingPermission(uri, extras, true)` gate.

**Effort:** ~1-2 days. Defer until after PR 4.6 (control_transfer) ships.

---

## Qualcomm bulletin backfill (CDN-throttled)

**Source:** Carried forward from M1-M4 closure. CodeLinaro CDN rate-limits
the bulk-resolver from filling in the historical Qualcomm patch corpus.

**Concrete action:** Run `absp resolve --vendor qualcomm --backfill` in
small batches (10-20 CVEs per run, ~1 day apart) until the CodeLinaro
recover rate stalls.

**Effort:** Background; no schedule. Self-throttling.

---

## Arm Mali parser

**Source:** M3 deferral. Arm Security Center is a rolling page rather than
monthly, and the parser was deprioritised when Samsung / Qualcomm / MediaTek
covered the vendor surface that mattered for the calibration corpus.

**Concrete action:** Write `absp/ingest/arm_parser.py`. Spec is in the M3
section of the original delivery plan
(`/home/stdnoerr/.claude/plans/i-want-your-help-giggly-island.md`).

**Effort:** ~1 day, including fixtures.

---

## Bindiff phase

**Source:** Out of scope by design (separate planning document required).
Not blocked on anything; just not scheduled.
