---
name: project-androidbulletin
description: AndroidBulletin pipeline at /home/stdnoerr/VR/AndroidBulletin — multi-catalog CodeQL bug-finding pipeline mining historical Android EoP CVEs to discover new bugs
metadata: 
  node_type: memory
  type: project
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Goal:** Build an `absp` pipeline that ingests Android Security Bulletins, recovers fix commits, and runs sink-scoped CodeQL queries against AOSP to surface candidate bugs structurally similar to historical fixes. Find new Android Java framework EoP bugs.

**Architecture (multi-catalog, established in 2026-05-16 pivot):**
- PR 1 (shipped): bulletin ingest
- PR 2 (shipped): fix-commit recovery
- PR 3 (shipped): file_uri sink catalog (276 rows at android-16.0.0_r4)
- PR 4 (shipped): Q1 (file_uri) — 22 production candidates
- PR 4.5 (shipped 2026-05-19, commit f86ae58): state_mutation catalog + SM1 query — 107 catalog rows, 69 candidates
- PR 4.6 (shipped 2026-05-19): control_transfer catalog + CT1 query — 138 catalog rows, 421 candidates
- PR 5 (unblocked, brief pending): Cuttlefish verifier integration
- PR 6-9: litmus harness, PoC templates, verifier, continuous pipeline

**Calibration methodology (from `2026-05-16-multi-catalog-pivot.md`):**
- Each catalog needs ≥5 historical CVEs with verified patch evidence.
- Each query needs ≥3 calibration CVEs from its catalog + ≥1 held-out CVE.
- Per-CVE acceptance: function-level diff between pre-fix and post-fix CodeQL DBs (`(file, function)` that fires pre-fix doesn't fire post-fix).
- Calibration sets live in `scripts/codeql_litmus.yml`; failing CVEs stay in the manifest with `# expected: FAIL — see FOLLOWUP item N` so the validate run auto-re-tests when followups land.

**Gate predicate methodology:**
- One query per catalog, with a wide `isXConsumed` predicate that disjunctively covers all verified gate idioms across calibration CVEs.
- Pre-coding rule: scaffold the gate predicate and unit-test against synthetic fixtures (one per idiom + a no-gate baseline) BEFORE writing the production .ql. PR 4.6 followed this and 6/6 fixtures passed.
- Don't use CodeQL `DataFlow::localFlow` for in-query propagation tracking — Q1.b's PathGraph OOM precedent. Use BB-dominance + AST-arg-position + lifting local-var capture into the source predicate.

**FOLLOWUP tracking:** `FOLLOWUP.md` at repo root lists deferred gaps with concrete repair actions. As of PR 4.6 sign-off, four open items: notification_policy_write rule (SM1), CT1 path-problem reformulation (CT1), pending_intent_override addFlags pattern (CT1), file_uri write-action variant (future Q1.c).

**Combined candidate budget:** ≤1200 across all classes. As of PR 4.6: Q1=22 + SM1=69 + CT1=421 = 512. Comfortable.

**Why:** User wants a pipeline that converts historical CVE patterns into new-bug candidates, validated by Cuttlefish (when available) and submitted to Android bug bounty.

**How to apply:** When asked about next steps, check git log for what's actually committed before recommending; the briefs dir is `.gitignore`d so what's in `absp/sinks/.briefs/` doesn't reflect committed state. Always read the latest smoke report and FOLLOWUP.md before recommending follow-up work.

Related: [[feedback-verify-patches-before-briefs]], [[feedback-catalog-by-gated-op]], [[reference-androidbulletin-paths]].
