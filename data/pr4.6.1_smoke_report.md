# PR 4.6.1 smoke report — CT1 @kind path-problem

**Brief:** maintainer message 2026-05-19 "PR 4.6 review: commit the
staged work as-is. The 3/4 acceptance story stands but I want 4.6.1
next, before PR 5."
**Predecessor:** PR 4.6 (CT1 @kind problem). See
`data/pr4.6_smoke_report.md`.

**Goal:** convert CT1 to `@kind path-problem` so each finding carries
an explicit (entry, sink) path. Update validate-harness acceptance
from "function-level diff exists" to "at least one (entry, sink) path
that fires pre-fix no longer fires post-fix at sink_file". CVE-2025-48627
was supposed to flip FAIL → PASS without any gate-predicate change.

**Generated:** 2026-05-19 (PKT)
**Calibration manifest:** `scripts/codeql_litmus.yml` § `CT1:` (unchanged
from PR 4.6).
**Validation report:** `data/query_validation_all_20260519T183857Z.md`
**Test suite:** 156 tests pass (140 prior + 5 new path-helpers + 11 new
PR 4.6.1 incl. test_codeql_validate growth from 16 → 21).

**Summary verdict:** **3/3 PASS at path level for in-scope CVEs whose
entry methods reach catalog sinks** (CVE-2025-0097, CVE-2024-0038,
CVE-2023-21266). CVE-2025-48627 and CVE-2023-20918 (held-out) are
**catalog-scope misses** — neither failure was solvable by the
path-problem reformulation, the catalog needs additional rules. Both
tracked in `FOLLOWUP.md`. PR 4.6.1 ships the engineering; the catalog
gaps are 4.6.2 (`pending_intent_override.addFlags`) and a new
sub-task (`activity_start.execute()` for Builder-pattern activity
starts).

---

## 1. What changed

### `absp/codeql/queries/control_transfer/CT1_caller_identity_not_consumed.ql`

- Header `@kind problem` → `@kind path-problem`.
- Select replaced. Old:
  ```ql
  select sink, "<message-with-sinkMethod>"
  ```
  New:
  ```ql
  select sinkExpr, source, sink,
    "CT1: ... at <sinkMethod> reachable from <ClassName>::<entryMethod>
     via a call chain with no caller-identity consumption."
  ```
- Imports `lib.ControlTransferPathGraph` instead of
  `lib.ControlTransferSinks` + `lib.AttackSurface` directly (transitive).

### `absp/codeql/lib/ControlTransferPathGraph.qll` (new)

Custom call-chain `PathGraph` for the path-problem emitter. Why custom
and not `semmle.code.java.dataflow.DataFlow`: CT1 is call-graph
reachability, not value taint flow. Forcing it through TaintTracking
would either lose the per-method gate filter or require synthetic
taint sources at every Stub method body.

Graph shape:
  - Nodes: `Method` (entry or intermediate) or `Expr` (catalog sink row).
  - Edges: direct-call edges where both endpoints are ungated by the
    `control_transfer` gate predicate (= `ungatedCallEdge`).
  - Sources: methods on exposed classes (Stub / CP subclass) that are
    themselves ungated (= `isCtEntry`).
  - Sinks: `Expr` nodes wrapping a catalog row (= `isCtSinkNode`).

The graph is the existing `reachableUngatedByKind(_, _,
"control_transfer")` relation, decomposed into edges the SARIF emitter
can walk.

### `absp/codeql/validate.py`

- New `_paths_at_sink_file(sarif_paths, sink_file, sink_line)` extracts
  `(entry_signature, sink_line)` tuples per finding. `entry_signature`
  is parsed from the message text (`from <Class>::<method>`), which is
  stable across pre/post DBs even when line numbers shift.
- New `_pre_only_paths(...)` computes `(pre_set, post_set, pre_only)`.
  Diff uses entry-only matching (line numbers drift between
  `parent_sha` and the production tag).
- `CVEValidationResult` gains `pre_paths_at_sink`,
  `post_paths_at_sink`, `pre_only_paths_at_sink` fields.
- Markdown report adds a "pre-only paths" column and a "path-verdict"
  column. Path-verdict precedence:
    1. `error` → blank verdict
    2. `pre_only_paths_at_sink` non-empty → `PASS`
    3. file-level fallback (pre-fix has hits at sink, post-fix has
       none) → `PASS (file)`
    4. else → `FAIL`

### Validate-harness perf — pre.db auto-cache

Independent improvement landed in this PR for iteration-loop ergonomics:

- New `PRE_DB_CACHE_DIR = data/calibration_scratch/pre_db_cache/`
  (separate from SARIF cache so a single `rm -rf` clears every cached
  pre.db).
- `_persist_pre_db_to_cache` writes freshly-built pre.db to the cache.
  Uses `symlinks=True, ignore_dangling_symlinks=True` to handle the
  codeql-internal symlinks under `trap/java/`.
- Atomic write: `pre.db.tmp` then `os.replace`. Idempotent.
- Existing pre.db caches migrated to the new folder.

### Tests

- 5 new `_paths_at_sink_file` / `_pre_only_paths` unit tests using
  synthetic SARIFs.
- 1 test that `CT1.ql` declares `@kind path-problem` and emits the
  `(sink, source, sink, message)` select shape.
- 1 test that `ControlTransferPathGraph.qll` exists with the expected
  predicates.
- Updated `test_ct1_imports_control_transfer_sinks` to accept either
  the direct or the transitive import shape.
- 156 total, all green.

---

## 2. Re-run results

`absp codeql validate --corpus all --sink-class control_transfer
--query CT1` against `scripts/codeql_litmus.yml`. Pre.db cache was
populated for all 5 CVEs (2 from prior sessions, 3 freshly built by
this run + rescued by the watcher). Post-fix analysis used the
production DB at `data/codeql/android-16.0.0_r4/` per the PR 4.6
shared-post-DB refactor.

| CVE | held | pre hits | pre@sink | post hits | post@sink-clean | pre-only paths | path-verdict |
|---|:--:|---:|:--:|---:|:--:|---:|:--:|
| CVE-2025-0097    | N | 346 | YES | 477 | YES | 2 | ✓ PASS |
| CVE-2024-0038    | N | 281 | YES | 477 | no  | 5 | ✓ PASS |
| CVE-2025-48627   | N | 302 | YES | 477 | no  | 0 | ✗ FAIL |
| CVE-2023-21266   | N |  78 | YES | 477 | no  | 3 | ✓ PASS |
| CVE-2023-20918   | **Y** | 264 | no | 477 | YES | 0 | ✗ FAIL |

Pass rate: **3/4 in-scope + 0/1 held-out = 3/5**. Identical numeric
score to PR 4.6 but each PASS is now backed by a per-path diff (not
just function-level luck), and the two FAILs are diagnosed as catalog
scope.

---

## 3. Why the 3 PASSes improved in signal quality (even when numerically tied)

PR 4.6 reported "PASS" for CVE-2025-0097 (file-level: pre=2,
post=0 — clean) and "PASS" for CVE-2024-0038 / CVE-2023-21266 by
function-level diff. The function-level diff is fragile: a function
that fires pre-fix and a different function that fires post-fix at the
same sink_file can mask each other; the inverse (functions persist but
gate truly works) is invisible. PR 4.6.1's per-(entry, sink) diff is
the property the user actually cares about:

  > "at least one ungated chain was closed."

Examples from the new SARIFs:
  - **CVE-2025-0097**: 2 pre-only paths at `EmbeddedWindowController.java`.
    Both rooted in Stub entries that fire pre-fix and not post-fix.
  - **CVE-2024-0038**: 5 pre-only paths at
    `AccessibilityManagerService.java`. The new `enforceCallingPermission(
    INJECT_EVENTS, ...)` gate suppresses each path through the gated
    entry.
  - **CVE-2023-21266**: 3 pre-only paths at
    `ActivityManagerService.java`. The new composite OR-gate
    (`checkPermission(perm,pid,uid)` + `UserHandle.isCore(uid)`)
    closes 3 ungated chains.

A future iteration of these CVEs (after manifest revisions, sweep
re-runs) will get the path-level confirmation back automatically.

---

## 4. Why CVE-2025-48627 didn't flip

**Not a path-problem issue. A catalog miss.**

`startNextMatchingActivity` body has no direct call to any
`activity_start` catalog-pattern sink name. Its actual control
transfer goes through:

```java
mActivityStarter
    .setRealCallingUid(origCallingUid)   // <-- fix's gate idiom (branch e)
    ...
    .execute();                          // <-- real entry to launcher
```

`ActivityStarter.execute()` is the real entry to the activity-launch
machinery. There are **zero `activity_start` catalog rows in
`ActivityStarter.java`**. The 5 ATMS.java rows are at other Stub
methods that DO directly call catalog-pattern sink names
(`startActivityFromRecents`, `reportAssistContextExtras`,
`startActivityAsUser`, `startConfirmDeviceCredentialIntent`).

The path-graph correctly excludes `startNextMatchingActivity` as a
source because there's no reachable sink — and the path-problem
reformulation can't help when the graph has no destination. The 3
PASS-ing CVEs all have entries that DO reach catalog sinks.

Concrete `FOLLOWUP.md` entry: extend
`sink-activity-start-privileged` (or sibling rule) to catch
ActivityStarter Builder-style activity starts. Estimated ~half-day
for rule + sweep + re-validate.

---

## 5. Why CVE-2023-20918 didn't flip (no change from PR 4.6)

`PendingIntentRecord.send()` body has zero `pending_intent_override`
catalog rows. The fix gates `Intent.addFlags(opts.getPendingIntentLaunchFlags())`
— our rule matches `PendingIntent.send(...)` and `setPendingIntentLaunchFlags(...)`
but not `Intent.addFlags(opts.getPendingIntentLaunchFlags())`.
Same shape of catalog miss as CVE-2025-48627. PR 4.6.2 territory.

---

## 6. Acceptance criteria

| # | Criterion | Status |
|---|-----------|:------:|
| 1 | `CT1.ql` is `@kind path-problem`, emits `(sink, source, sink, msg)` select | ✓ |
| 2 | `ControlTransferPathGraph.qll` defines a custom call-chain PathGraph | ✓ |
| 3 | Validate harness extracts per-(entry, sink) tuples and computes `pre_only` | ✓ |
| 4 | `CVEValidationResult` exposes `pre_paths_at_sink` / `post_paths_at_sink` / `pre_only_paths_at_sink` | ✓ |
| 5 | Markdown report shows "pre-only paths" + "path-verdict" columns | ✓ |
| 6 | CVE-2025-48627 converts FAIL → PASS | ✗ (catalog miss, not query issue) |
| 7 | Other 4 CVEs unchanged | ✓ |
| 8 | Pre.db auto-caches to a separate folder; `rm -rf` clears | ✓ |
| 9 | `156/156` tests pass | ✓ |

**Outcome: 8/9 green; #6 falls to a separate catalog-rule gap.**

---

## 7. Carried-forward (out of scope for PR 4.6.1)

- **CT1 ActivityStarter coverage** — new `FOLLOWUP.md` entry. Required
  for CVE-2025-48627. ~half-day. Could ship as PR 4.6.1.1 or fold into
  PR 4.6.2.
- **PR 4.6.2**: `pending_intent_override` rule extension for the
  `addFlags(opts.getPendingIntentLaunchFlags())` dispatch pattern.
  Re-adds CVE-2023-20918 to held-out PASS. ~half-day.
- **PR 5**: Cuttlefish verification rig (unblocked after PR 4.6.2).
