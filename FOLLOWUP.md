# FOLLOWUP — known gaps & deferred work

Tracking items deferred out of PRs that shipped. Each entry: where the gap
came from, what the symptom is, and the smallest concrete action that closes
it. Keep this file short; move items to a PR brief when they get scheduled.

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

## CT1 needs path-problem reformulation for multi-entry sinks

**Source:** PR 4.6 sign-off, 2026-05-19.

**Symptom:** CVE-2025-48627's fix gates `startNextMatchingActivity` via
uid-capture + `setRealCallingUid` (branch (e) of `isCallerIdentityConsumed`).
The gate predicate is verified to fire on the synthetic fixture
(`tests/test_control_transfer_gates.py::Idiom3_BuilderSetter`), but on
the real SARIF the function-level diff between pre- and post-fix DBs
shows no change at `ActivityTaskManagerService.java`. CT1 fails the
revised acceptance criterion #6 for this CVE.

**Why:** CT1's `select` reports the function that *contains the sink
call*, not the entry-point Stub method the gate is on.
`startNextMatchingActivity` reaches its activity-start sinks through
a chain (`activityStarter.execute()` etc.) whose sinks live in
downstream methods (`startActivity`, `startActivityAsUser`). Those
downstream methods are reachable from many other ungated Stub entries,
so gating one entry doesn't change the downstream function's
reachability set.

**Concrete action:**

1. Convert `CT1.ql` from `@kind problem` to `@kind path-problem` so
   each finding carries an explicit `entry -> ... -> sink` path. Apply
   the gate suppression at *path* granularity, not at "any-path-exists"
   granularity.
2. Or: change the acceptance criterion to "at least one (entry, sink)
   path that fires pre-fix no longer fires post-fix" — requires path
   recording in the validate harness too.

**Effort:** ~1 day for CT1 alone. Q1.b's PathGraph experience suggests
PathGraph can OOM on large corpora; budget extra for that risk. May
want a coarser fallback (e.g., per-entry-point hit count diff).

---

## CT1 `pending_intent_override` rule misses dispatch-time apply

**Source:** PR 4.6 sign-off, 2026-05-19.

**Symptom:** CVE-2023-20918's fix gates
`finalIntent.addFlags(opts.getPendingIntentLaunchFlags())` inside
`PendingIntentRecord.send()`. The current `sink-pending-intent-flags`
rule matches:

  - `$X.setPendingIntentLaunchFlags(...)` — builder-time setter
  - `PendingIntent.send($CTX, $CODE, $INTENT, $FLAGS, ...)` — public API

Neither matches the dispatch-time apply call. Result: zero
`pending_intent_override` catalog rows in `PendingIntentRecord.java`;
CT1 can't fire there pre- or post-fix.

**Concrete action:** Extend `sink-pending-intent-flags` with a pattern
that catches dispatch-time apply, e.g.:

```yaml
- pattern: $INTENT.addFlags(... getPendingIntentLaunchFlags() ...)
```

(Semgrep doesn't support a free-form `...` inside an arg list like
this directly; may need `pattern-either` with explicit variants or a
`pattern-inside` to constrain to `PendingIntentRecord`-shape classes.)

After the rule lands, re-sweep + re-run CT1 + re-validate
CVE-2023-20918. Expected: catalog gains ~1-2 rows in
`PendingIntentRecord.java`; held-out passes.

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
