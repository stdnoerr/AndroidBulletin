# Multi-catalog architecture pivot

**Date:** 2026-05-16
**Status:** Approved, in flight
**Supersedes:** the implicit "one catalog covers all attack models" assumption baked into PR 3 + PR 4
**Companion briefs:** `2026-05-16-pr4.5-state-mutation.md`, `2026-05-16-pr4.6-control-transfer.md`

## Why we're pivoting

PR 4 went through three smoke-calibration cycles, each landing at 0/4. Root cause confirmed by corpus mining (968 cached patches, 940 CVEs with fix commits):

**Zero CVEs in the corpus** match `(Q4/Q5/Q6 gate-shape) AND (file/URI sink in the touched file)`. Q4/Q5/Q6 were designed for the same file/URI sink set Q1 targets, but the historical bugs that *fit* the Q4/Q5/Q6 attack models all live on **non-file sinks**:

- CVE-2025-0097 (Q4 calibration): sink is `transferToHost(callingUid, ...)` — touch-input transfer, not a file op.
- CVE-2024-34738 (Q5 calibration): sink is `AppOpsService.setMode` style — state mutation, not a file op.
- CVE-2025-48585 (Q6 calibration): sink is `ProfilingService.requestProfiling` — system-control op, not a file op.

The original PR 4 brief was overspecified. Six queries were defined because the attack-model statement had multiple plausible variants; only one variant (Q1, path-injection into file/URI sinks) has historical density in the file/URI sink class.

The agent's three rewrites were technically correct each time. The bug was upstream — the choice of *one catalog* (file/URI sinks) being asked to support attack models that target different sink classes.

## The architectural model

PR 3's `sink` table schema is general — `(sink_type, file, function, lineno, trust_check, untrusted_params, confidence)`. Nothing in the schema requires `sink_type` to be file-only. We use this lever.

**Sink classes are bug-class-specific catalogs.** Each catalog answers "where in AOSP is this kind of privileged operation performed, and is the canonical gate for this kind of operation present?"

```
absp/sinks/
├── rules-file-uri.yml         ← current rules.yml, ~276 catalog rows. Shipped in PR 3.
├── rules-state-mutation.yml   ← new. Privileged state writes. Target ~150-300 rows.
├── rules-control-transfer.yml ← new. Privileged execution/input transfers. Target ~100-200 rows.
└── rules-info-disclosure.yml  ← deferred. Cross-package data reads.
```

Each catalog is small (target 100-500 rows). Each has its own classifier prompt scoped to its bug class. Each drives its own query bank with bug-class-specific gate detectors.

Queries become:

```
absp/codeql/queries/
├── file_uri/
│   ├── Q1a_path_injection_direct.ql       ← shipped
│   ├── Q1b_path_injection_cp_delegation.ql ← shipped
│   └── Q1c_missing_uri_perm.ql             ← future, if corpus develops the shape
├── state_mutation/
│   ├── SM1_stub_writes_state_no_perm.ql
│   ├── SM2_stub_writes_state_caller_pkg_unverified.ql
│   └── SM3_clear_identity_before_state_write.ql
└── control_transfer/
    ├── CT1_stub_transfers_input_no_uid_capture.ql
    └── CT2_stub_dispatches_intent_for_caller.ql
```

Query IDs across catalogs use catalog-prefix namespacing. `Q1` stays the file/URI identifier; `SM*` for state_mutation, `CT*` for control_transfer. The `is_in_attack_model` gate extends to recognize all prefixes. The candidate table's `query_id` column is the join key on bug class.

## Methodology — how to define a new sink class

To prevent the next "we should add a sink class" moment from re-deriving the architecture, here's the standard.

A sink class qualifies for its own catalog when **all four** hold:

1. **Concrete sink patterns.** Identifiable via semgrep rules in 5-15 patterns. Not "anything privileged" — specific named callees or signatures. (File/URI: `new File`, `Paths.get`, etc. State_mutation: `setMode`, `setApplicationEnabledSetting`, etc. Control_transfer: `transferTouchGesture`, `injectInputEvent`, etc.)
2. **A named gate type that the canonical fix adds.** The bug class is "missing X"; the fix adds X. If there's no consistent gate idiom, the queries can't distinguish buggy from fixed. (File/URI: canonicalize-and-allowlist. State_mutation: caller-package or perm-check. Control_transfer: caller-UID-captured-before-clear.)
3. **At least 5 historical CVEs in the corpus.** Below 5, calibration is unreliable — you can't tell signal from noise.
4. **Catalog count stays under 500 rows.** Above that, classifier precision degrades and query candidate volume overwhelms the verifier.

If a proposed bug class fails any of (1)-(4), don't add the catalog. Either fold its candidates into an existing class (the precedent: Q2 and Q3 folded into Q1 in the original PR 4 cycle) or defer the class until the corpus develops density.

## Catalog roster

| Catalog | Status | Calibration density | Notes |
|---|---|---|---|
| `file_uri` | Shipped (PR 3) | 5 strong CVEs (Q1) | Q1.a + Q1.b queries calibrated |
| `state_mutation` | Brief drafted, PR 4.5 | 5 strong CVEs (mined) | Next implementation |
| `control_transfer` | Brief drafted, PR 4.6 | 5 strong CVEs (mined) | Implementation after PR 4.5 |
| `info_disclosure` | Deferred | Mining shows ~30+ candidates but classifier prompt design is non-trivial | Open after PR 4.6 lands, before PR 5 if budget permits |

## PR sequencing — revised

| PR | Was | Now | Why |
|---|---|---|---|
| 4 | Q1+Q4+Q5+Q6 single bank | **Q1 (file_uri) only.** Ship Q1, calibrated 5/5. Mark Q4/Q5/Q6 designs as superseded by `state_mutation` + `control_transfer` catalogs. | Original spec was wrong; ship what works. |
| 4.5 | n/a | `state_mutation` catalog + 2-3 queries + calibration | New work, ~3 days |
| 4.6 | n/a | `control_transfer` catalog + 2-3 queries + calibration | New work, ~3 days |
| 5 | Cuttlefish | Cuttlefish (unchanged) | Now meaningful because candidate stream covers ≥3 bug classes |
| 6 | Litmus + harness | Litmus + harness, calibration corpus expanded to all 3 classes | More CVEs to litmus-test |
| 7 | PoC template library | PoC template library, per-bug-class templates | One template per query, ≈10 templates total |
| 8 | Verifier | Verifier (unchanged) | Now exercised against a representative candidate distribution |
| 9 | Continuous pipeline | Continuous pipeline (unchanged) | |

Calendar cost of the pivot: +6 days for PR 4.5 + PR 4.6. PR 5 was blocked on PR 4 anyway, so net schedule impact is +3 days plus rework already absorbed.

## Decision log

- **2026-05-15**: PR 4 smoke calibration v1 fails 0/4. Diagnosis: per-project DBs miss framework supertypes.
- **2026-05-15**: PR 4 v2 smoke fails 0/4. Diagnosis: shared-sink + path-insensitive analysis can't distinguish buggy chain from other chains.
- **2026-05-16**: PR 4 v3 smoke fails 0/4. Cross-method rewrites work structurally; recall still misses. Final diagnosis: calibration CVEs target non-file sinks; queries target file sinks. Category error in calibration design.
- **2026-05-16**: Pivot to multi-catalog architecture. PR 4 ships Q1 only. PR 4.5 + 4.6 add new catalogs.

## Out of scope for the pivot

- The verifier (PR 8) is unchanged. It compiles + runs candidates regardless of query_id.
- The PoC template library (PR 7) needs one template per query but the templating machinery from PR 2 is reusable across bug classes.
- The catalog schema is unchanged; only the rules + classifier prompts + queries differ per catalog.
- The continuous pipeline (PR 9) is unchanged — it runs all queries against every new bulletin.

If a future bug class fails the methodology test in §4, do not implement a fourth catalog. Re-evaluate the corpus or defer.
