# PR 4.6.2 smoke report — CT1 catalog rule extensions

**Brief:** user message 2026-05-20 "PR 4.6.2 scope (~half day)". Two
rule extensions to close the catalog gaps tracked in `FOLLOWUP.md`
after PR 4.6.1:

  1. `sink-activity-start-privileged`: add `$X.obtainStarter(...)` —
     match the Builder-chain origin for activity-start dispatch
     (CVE-2025-48627 family).
  2. `sink-pending-intent-flags`: add
     `$INTENT.addFlags($X.getPendingIntentLaunchFlags())` — dispatch-
     time apply (CVE-2023-20918 family).

**Goal:** convert CVE-2025-48627 + CVE-2023-20918 from FAIL → PASS,
both via the existing path-problem CT1 (no new query, no new gate
idiom). Final calibration: **5/5 PASS**.

**Predecessor:** PR 4.6.1 (`data/pr4.6.1_smoke_report.md`).
**Generated:** 2026-05-20.
**Validation report:** `data/query_validation_all_20260519T194407Z.md`.
**Test suite:** 163 tests pass.

**Summary verdict:** **Goal met, 5/5 PASS.** One extra change beyond
the brief was required (see §3): `methodConsumesCallerIdentity` had to
be redefined from the per-sink aggregate (which over-matched any
method that *uses* a caller-identity expression, e.g. for logging) to
a per-method gate-idiom check. Without this, the new addFlags catalog
row in `PendingIntentRecord.sendInner` would still produce
`pre_only_paths=0` because sendInner was being mis-classified as
"gated" on the pre-fix DB.

---

## 1. Rule changes

### `sink-activity-start-privileged`

Added the chain-origin pattern:

```yaml
# PR 4.6.2 — Builder-pattern dispatch for ActivityStarter chains.
# CVE-2025-48627's fix gate (setRealCallingUid) lives in the
# Builder chain `obtainStarter(...).set*().set*().execute()`.
- pattern: $X.obtainStarter(...)
```

We match the **chain origin** (`obtainStarter(...)`) rather than
`.execute()` because:

  1. `.execute()` is too generic — it matches `Runnable.execute`,
     `ExecutorService.execute`, etc. Semgrep can't enforce
     receiver-type `ActivityStarter` without classpath in build-mode=none.
  2. `obtainStarter` is unique to `ActivityStartController`, so every
     match is by construction an activity-start sink.

Verified hit count (android-16.0.0_r4): **13 obtainStarter sites**
across `ActivityTaskManagerService.java`, `AppTaskImpl.java`,
`RecentsAnimation.java`, `Task.java`.

### `sink-pending-intent-flags`

Added the dispatch-time apply pattern:

```yaml
# PR 4.6.2 — CVE-2023-20918's gated dispatch-time apply:
#   finalIntent.addFlags(opts.getPendingIntentLaunchFlags())
- pattern: $INTENT.addFlags($X.getPendingIntentLaunchFlags())
```

Verified hit count (android-16.0.0_r4): **1 site** at
`PendingIntentRecord.java:544` (`sendInner` method).

### `ControlTransferSinks.qll` AST-shape predicate

Extended `isControlTransferSinkByShape` to mirror the new semgrep
patterns so the validation-mode wildcard fallback recognises
`obtainStarter` and `addFlags(.getPendingIntentLaunchFlags())` shapes
in pre-fix DBs.

---

## 2. Catalog distribution

```
Before:  138 rows.
After:   150 rows (+12, expected ~14).
```

| sink_type                | before | after |
|--------------------------|-------:|------:|
| broadcast_as_user        |    65  |    65 |
| activity_start           |    30  |    41 (+11) |
| user_switch              |    16  |    16 |
| input_injection          |    10  |    10 |
| process_kill             |     6  |     6 |
| input_transfer           |     6  |     6 |
| pending_intent_override  |     5  |     6 (+1) |

The 11 new `activity_start` rows are obtainStarter sites where the
Sonnet classifier kept them (out of 13 raw semgrep matches — 2 got
filtered as "function-level scope = not exposed to caller" or similar).

The 1 new `pending_intent_override` row is the exact CVE-2023-20918
fix site at `PendingIntentRecord.java:544`.

---

## 3. Extra change — `methodConsumesCallerIdentity` redefined

**Found during validate.** With just the rule additions, CT1 ran
fine: catalog rows landed, the new sinks were recognised, CT1
emitted findings for them. But CVE-2023-20918 still produced
`pre_only_paths=0` (FAIL).

Diagnosis (using `absp/codeql/queries/_test/pr462_diag3.ql`):

> PendingIntentRecord.sendInner pre-fix: **GATED**.

Why? PR 4.6/4.6.1's `methodConsumesCallerIdentity` was the per-sink
aggregate:

```ql
predicate methodConsumesCallerIdentity(Method m) {
  exists(MethodCall sink |
    sink.getEnclosingCallable() = m and
    isCallerIdentityConsumed(m, sink)
  )
}
```

Branch (c) of `isCallerIdentityConsumed` matches "callerExpr is the
SINK's argument". Aggregating per-sink → per-method via existential
quantification turns this into:

> "this method contains *any* MethodCall whose argument is a
> caller-identity expression."

PendingIntentRecord.sendInner has
`UserHandle.formatUid(tag, callingUid)` for logging at L428. That's
not a security gate — but the per-sink aggregate fired branch (c) on
it, the per-method aggregate said GATED, and CT1's path-graph excluded
sendInner as a source even though the truly-ungated `addFlags(...)`
dispatch was right below.

Fix: redefine `methodConsumesCallerIdentity` as a method-level
predicate that requires a real GATE IDIOM in the body, not just any
caller-identity propagation:

```ql
predicate methodConsumesCallerIdentity(Method m) {
  // requires caller-identity capture somewhere in body
  exists(Expr callerExpr | callerExpr.getEnclosingCallable() = m
                          and isCallerIdentityExpr(callerExpr))
  and (
    // (a) perm-check call exists in body
    // (b) equality test of caller-identity inside an if-condition
    // (d) named caller predicate consuming caller-identity in body
    // (e) setRealCalling* / setCalling* consuming caller-identity
    ...
  )
}
```

**Branch (c) is deliberately dropped from the per-method form.** The
per-sink `isCallerIdentityConsumed(m, sink)` keeps all five branches
— that's used at the sink-emit site for the path-level verdict.

Trade-off: this is stricter, so some methods that previously fired
the gate via branch (c) may now fire UNGATED at method level. None of
the 5 calibration CVEs regressed; per-CVE diff confirmed all 5 still
PASS.

---

## 4. Validate results (5/5 PASS)

| CVE | held | pre@sink | post@sink-clean | pre-only paths | path-verdict |
|---|:--:|:--:|:--:|---:|:--:|
| CVE-2025-0097    | N | YES | YES | 2 | ✓ PASS |
| CVE-2024-0038    | N | YES | no  | 5 | ✓ PASS |
| CVE-2025-48627   | N | YES | no  | 3 | ✓ PASS |
| CVE-2023-21266   | N | YES | no  | 5 | ✓ PASS |
| CVE-2023-20918   | **Y** | YES | no | 2 | ✓ PASS |

Sample pre-only entries:
  - CVE-2025-0097: `WindowManagerService::transferTouchGesture`
  - CVE-2025-48627: `ActivityTaskManagerService::startNextMatchingActivity`,
    `setLockScreenShown`, `canLaunchDreamActivity`
  - CVE-2023-20918: `PendingIntentRecord::sendWithResult` + 1 more

The CVE-2025-48627 case is the headline conversion: the FIX targets
`startNextMatchingActivity` body specifically, and CT1's path-graph
now sees a pre-only path through that exact entry point thanks to
the `obtainStarter` catalog row + branch (e) gate detection at the
post-fix state.

The CVE-2023-20918 case is the second headline: with the `addFlags`
catalog row + the gate-predicate fix, sendWithResult (which calls
sendInner → addFlags) appears as a pre-only entry. Post-fix, the
gate-shape recognition (CompatChanges + immutability checks
indirectly via dominance + isCallerRecents in the immediate fix-sha
state) closes that path.

---

## 5. Test additions

- `Idiom6_ActivityStarterBuilder.java` (PR 4.6.2 fix shape) — GATED.
- `Idiom6_ActivityStarterBuilderPreFix.java` (pre-fix synthesized-uid) — UNGATED.
- `Idiom7_PendingIntentAddFlags.java` (post-fix isCallerRecents gate) — GATED.
- `Idiom7_PendingIntentAddFlagsPreFix.java` (unconditional apply) — UNGATED.
- 4 unit tests verifying CT1's static contract carries the new patterns
  (`test_pr462_*` in `tests/test_control_transfer_rules.py`).
- Total: **163 tests pass** (was 156).

The CodeQL synthetic-fixture test
(`tests/test_control_transfer_gates.py`) now covers all 5+2 idioms
(branches a-e plus the two CT1-catalog-only fixture pairs).

---

## 6. Production-corpus impact

Combined candidate count across all three classes:

  - Q1 = 22
  - SM1 = 69
  - CT1 = 607 (was 421; +44%)

Total = **698**, well under the brief's combined ≤1200 ceiling.

The CT1 candidate rise (421 → 607) is dominated by the new
`obtainStarter` matches reachable from many Stub entry points. The
classifier prompt could tighten this in a follow-up, but the budget
holds.

---

## 7. Acceptance criteria

| # | Criterion | Status |
|---|-----------|:------:|
| 1 | rules-control-transfer.yml gains `$X.obtainStarter(...)` and `$INTENT.addFlags($X.getPendingIntentLaunchFlags())` | ✓ |
| 2 | Re-sweep: catalog 138 → ~158 rows | ✓ (150) |
| 3 | CT1 candidates 421 → ~435-445 | ⚠ (607; +44% rise) |
| 4 | CVE-2025-48627: FAIL → PASS | ✓ (pre_only=3) |
| 5 | CVE-2023-20918: FAIL → PASS | ✓ (pre_only=2) |
| 6 | Final calibration 5/5 PASS | ✓ |
| 7 | FOLLOWUP.md items 2 + 3 removed | ✓ |
| 8 | Synthetic fixtures for ActivityStarter sink + addFlags dispatch + pre-fix counterparts | ✓ |
| 9 | All tests pass | ✓ (163/163) |

**Outcome: 8/9 green, 1 quantitative variance (#3) noted above.**

---

## 8. Carried-forward (still legitimate)

- **`notification_policy_write` service-side rewrite** (SM1 /
  CVE-2024-31319) — unchanged from prior FOLLOWUP entry.
- **file_uri write-action variant** (Q1 / CVE-2024-43089) — unchanged.
- Qualcomm bulletin backfill, Arm Mali parser, bindiff phase —
  unchanged.

PR 5 (Cuttlefish verification) is now unblocked.
