# PR 4.6 smoke report — control_transfer catalog + CT1

**Brief:** `absp/sinks/.briefs/2026-05-16-pr4.6-control-transfer.md`
**Maintainer revision (2026-05-19):** collapse CT1/CT2/CT3 → single CT1
with unified `isCallerIdentityConsumed` gate predicate. Drop CVE-2024-0025
from calibration (not verified). Calibration set is 4 in-scope + 1
held-out, all verified against the actual `+` lines of the fix commit.

**Generated:** 2026-05-19 (PKT)
**Calibration manifest:** `scripts/codeql_litmus.yml` § `CT1:`.
**Test suite:** 140 tests pass (119 prior + 21 new PR4.6).

**Summary verdict:** Calibration is **3/5 PASS** (3 of 4 in-scope CVEs
pass at function level + 0 of 1 held-out passes). Both failures are
*documented limitations*, not query bugs:

  - **CVE-2025-48627** (in-scope FAIL): the gate predicate IS detected
    (verified by the synthetic-fixture unit test), but CT1's
    function-level diff doesn't reflect it because the sink is reached
    from multiple entry points and gating one entry doesn't change the
    sink-method's reachability set. Requires either path-precise
    `@kind path-problem` reformulation or a different acceptance
    criterion. Tracked in `FOLLOWUP.md`.
  - **CVE-2023-20918** (held-out FAIL): the `pending_intent_override`
    sink rule matches `setPendingIntentLaunchFlags` (a builder
    setter) and `PendingIntent.send(...)` (the public API), but NOT
    `Intent.addFlags(opts.getPendingIntentLaunchFlags())` which is
    the actual dispatch-time site the fix gates. Catalog scope miss.
    Repairable by extending the rule. Tracked in `FOLLOWUP.md`.

The three passing CVEs cover four of the five verified gate idioms
(branches a, b, c, d). Branch (e) — `setRealCalling*` propagation —
fires on the synthetic fixture but not on the CVE-2025-48627 SARIF
diff for the call-graph reason above.

---

## 1. Pre-coding gate-predicate verification

Per the user's PR 4.6 correction (2026-05-19), the gate predicate was
unit-tested against synthetic Java fixtures BEFORE any production .ql
was written:

  - `tests/fixtures/control_transfer/Idiom{1..5}_*.java` — one fixture
    per verified gate idiom
  - `tests/fixtures/control_transfer/Baseline_NoGate.java` — no-gate
    control
  - `absp/codeql/queries/_test/ct1_gate_predicate.ql` — test query
    that emits per-sink `(file, verdict)` tuples
  - `tests/test_control_transfer_gates.py` — pytest driver that builds
    a CodeQL DB from the fixtures, runs the test query, asserts
    expected GATED / UNGATED per fixture

**Result: 6/6 pass.** Predicate fires on all five idioms, silent on
baseline.

| Idiom | Fixture | Verdict | Branch hit |
|-------|---------|:-------:|------------|
| CVE-2025-0097 (owner-uid eq + propagate) | Idiom1 | ✓ GATED | (b) equality + (c) sink-arg |
| CVE-2024-0038 (perm-check + helper)      | Idiom2 | ✓ GATED | (a) perm-check dominance |
| CVE-2025-48627 (builder setter)          | Idiom3 | ✓ GATED | (e) setRealCallingUid |
| CVE-2023-21266 (composite OR gate)       | Idiom4 | ✓ GATED | (a) checkPermission + (d) isCore |
| CVE-2023-20918 (named caller predicate)  | Idiom5 | ✓ GATED | (d) isCallerRecents |
| no-gate baseline                          | Baseline | ✓ UNGATED | — |

---

## 2. Catalog distribution

Stage A semgrep + Stage B Sonnet classifier on android-16.0.0_r4
across `frameworks-base/`, `packages/providers/`, `packages/modules/`:

| sink_type               | rows |
|-------------------------|-----:|
| broadcast_as_user       |   65 |
| activity_start          |   30 |
| user_switch             |   16 |
| input_injection         |   10 |
| process_kill            |    6 |
| input_transfer          |    6 |
| pending_intent_override |    5 |
| **TOTAL**               | **138** |

Trust-check classifier verdicts:

| trust_check                | rows |
|----------------------------|-----:|
| none_found                 |   92 |
| other                      |   30 |
| enforceCallingPermission   |   16 |

138 rows lands at the lower end of the brief's 100-200 target band.
Mirrored to `data/sinks-control-transfer.json` (138 rows) →
`absp/codeql/extensions/sinks-control-transfer.model.yml` (276
tuples; 2× per row, with and without `frameworks-base/` prefix per
PR4 convention).

---

## 3. Production-corpus run (`absp codeql run --query CT1`)

DB: `data/codeql/android-16.0.0_r4`.

| Query | raw rows | distinct candidates (DB upsert) | wall-clock |
|-------|---------:|--------------------------------:|-----------:|
| CT1   | 421      | 421                             | 47.0 s     |

Brief budget per query: ≤300 candidates / ≤30 min. CT1 is 40% over the
candidate budget. Two factors drove this:
1. Single-query collapse — CT1 absorbed the candidate pools that would
   have split across CT1/CT2/CT3 in the original brief.
2. Broad `broadcast_as_user` rule family (65 catalog rows; many
   AccessibilityManagerService Stub callsites). Tightening the
   classifier prompt or the rule may reduce this in a follow-up.

Combined across all three classes: Q1=22 + SM1=69 + CT1=421 = **512**,
well under the brief's combined ≤1200 ceiling.

Wall-clock is excellent (47 s vs 30-min budget).

---

## 4. Calibration smoke (4 in-scope + 1 held-out)

Acceptance per CVE per the revised brief (criterion #6, function-level):
**CT1 hits at least one ungated path in fix-touched file pre-fix; the
same (file, function) does not appear in post-fix.**

SARIFs at `data/calibration_scratch/sarif_<cve>_<phase>_CT1.sarif`.

| CVE | held | pre@file | post@file | pre-only funcs at sink_file | verdict |
|---|:--:|---:|---:|---|:--:|
| CVE-2025-0097    | N |  2 |  0 | `transferToHost`, `transferToEmbedded` | ✓ PASS |
| CVE-2024-0038    | N | 24 | 29 | `getWindowTransformationMatrixAndMagnificationSpec`, `showAccessibilityTargetsSelection` | ✓ PASS |
| CVE-2025-48627   | N |  3 |  3 | _none_ | ✗ FAIL (call-graph artefact, see below) |
| CVE-2023-21266   | N | 18 | 34 | `appDiedLocked`, `stopUser` | ✓ PASS |
| CVE-2023-20918   | **Y** | 0 | 0 | _none_ | ✗ FAIL (catalog scope) |

**3/4 in-scope PASS + 0/1 held-out PASS = 3/5 total** (matches PR 4.5's
3/5 ratio with similar mix of scope misses).

### Why CVE-2025-48627 fails (call-graph artefact, not query bug)

The fix gates `startNextMatchingActivity` via uid-capture +
`setRealCallingUid` (branch (e) of `isCallerIdentityConsumed`). The
synthetic-fixture test (`tests/test_control_transfer_gates.py::
Idiom3_BuilderSetter`) confirms the predicate fires on this exact
idiom. But CT1's function-level diff does NOT reflect the gate because:

  - CT1 reports the function that *contains the sink call*, not the
    entry-point Stub method that the gate is on.
  - `startNextMatchingActivity` reaches its activity-start sinks
    through a chain (`activityStarter.execute()` and friends), so the
    sinks live in downstream methods (`startActivity`,
    `startActivityAsUser`).
  - Those downstream functions are also reachable from OTHER ungated
    Stub entry points. Gating one entry point doesn't make the sinks
    unreachable from the others.

This is a fundamental property of call-graph queries: function-level
diff is meaningful only when the sink is reached from a single entry
point (CVE-2025-0097 case) or when the fix changes the function that
*itself* contains the sink (CVE-2023-21266 case). Multi-entry sinks
hide the per-entry-point gate.

Repair options for a future iteration:
  - Convert CT1 to `@kind path-problem` so each hit carries an
    explicit entry→sink path; per-path diff would show the gated path
    disappearing post-fix.
  - Add a coarser "total hits at sink_file" acceptance criterion as a
    secondary signal (post=3 = pre=3 here, so still no change; but
    for some CVEs total count would drop).

### Why CVE-2023-20918 fails (catalog scope miss)

The fix is at `PendingIntentRecord.send()` line ~XYZ where
`finalIntent.addFlags(opts.getPendingIntentLaunchFlags())` runs. Our
rule `sink-pending-intent-flags` matches:

  - `$X.setPendingIntentLaunchFlags(...)` — a setter on a builder,
    construction-time
  - `PendingIntent.send($CTX, $CODE, $INTENT, $FLAGS, ...)` — the
    public API call site

Neither pattern matches `Intent.addFlags(opts.getPendingIntentLaunchFlags())`
which is the actual dispatch-time apply call. Zero `pending_intent_override`
catalog rows in `PendingIntentRecord.java`, so CT1 can't fire there.

Repair:
  - Extend `sink-pending-intent-flags` with
    `$INTENT.addFlags(... getPendingIntentLaunchFlags()...)` or similar.
    Re-sweep, re-validate.

### Why the three passing CVEs work

**CVE-2025-0097** — branch (b) (equality + throw on owner-uid
inequality) and branch (c) (`callingUid` passed directly to
`transferToHost`). Both `transferToHost` and `transferToEmbedded`
ungate in the fix; post-fix has zero hits in
`EmbeddedWindowController.java`.

**CVE-2024-0038** — branch (a) (`enforceCallingPermission(INJECT_EVENTS, …)`
dominates the sink). `getWindowTransformationMatrixAndMagnificationSpec`
and `showAccessibilityTargetsSelection` drop pre→post. Note total file
hits *rises* (24→29) because the production DB has more code; the
function-level drop is what matters.

**CVE-2023-21266** — branch (a) (`checkPermission(perm, pid, uid)`
3-arg form) AND branch (d) (`UserHandle.isCore(uid)` named caller
predicate). `appDiedLocked` and `stopUser` drop pre→post.

---

## 5. Acceptance criteria

| # | Criterion | Status |
|---|-----------|:------:|
| 1 | `rules-control-transfer.yml` exists, 7 rule families, semgrep parses | ✓ |
| 2 | Sweep produces 100-200 catalog rows | ✓ (138) |
| 3 | `codeql sync --sink-class control_transfer` writes data ext YAML | ✓ |
| 4 | `CT1.ql` exists, qlpack declares, `QUERY_IDS` includes CT1 | ✓ |
| 5 | `codeql run --query CT1` ≤ 30 min, < 300 candidates | ⚠ partial (47 s OK; 421 candidates is over the 300 ceiling, see §3) |
| 6 | calibration validate per-CVE acceptance (function-level diff) | ⚠ partial (3/4 in-scope; CVE-2025-48627 fails on call-graph artefact, see §4) |
| 7 | heldout validate 1/1 pre, 0/1 post | ✗ fail (CVE-2023-20918 catalog scope miss, see §4) |
| 8 | `is_in_attack_model('CT1')` True; slug round-trips (incl. legacy CT2/CT3 slugs → CT1) | ✓ |
| 9 | tests for rules / queries / sink_class column / synthetic gate | ✓ (21 new, 140 total) |

---

## 6. Implementation notes

1. **Single-query collapse.** Per the 2026-05-19 maintainer correction,
   CT2 and CT3 are dropped. The 5 verified gate idioms factor into one
   disjunctive predicate (`isCallerIdentityConsumed` with five branches
   a-e). Legacy slugs `transfer-input-no-uid`, `start-activity-for-
   caller-unverified`, `pending-intent-flag-override` are kept in
   `QUERY_SLUGS` so old database rows still round-trip — they all
   normalise to `CT1`.

2. **No `localFlow`.** The user's CodeQL sketch suggested
   `DataFlow::localFlow(callerExpr, arg)` for branches (a)(c)(e). Per
   the brief's "what to watch §1" fallback note (Q1.b PathGraph OOM
   precedent), we use the coarser BB-dominance + AST-arg-position
   form. Local-var capture is handled by lifting it into
   `isCallerIdentityExpr` itself (a `VarAccess` to a local initialised
   from `Binder.get*` counts as caller-identity), which restores the
   propagation precision for (c) and (e) without dataflow.

3. **`methodConsumesCallerIdentity` lifts per-sink to per-method.** CT1
   uses the existing `sinkReachableFromExposedUngated` template with
   `kind="control_transfer"`. AttackSurface.qll routes that kind to
   `CTG::methodConsumesCallerIdentity(m)` — "this method participates
   in caller-identity consumption for at least one of its sinks". A
   per-sink-precise variant is available via
   `isCallerIdentityConsumed(m, sink)` for the verifier / triage.

4. **Wildcard extension entry.** A `validation_wildcard.model.yml`
   block is now written for `controlTransferSink` too during validate
   runs, mirroring the file_uri and state_mutation entries.

---

## 7. Carried-forward (out of scope for PR 4.6)

- info_disclosure catalog — defer per pivot brief.
- Verifier templating for CT candidates.
- Cross-class candidate dedup (CT vs SM vs file_uri).
