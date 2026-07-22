---
name: feedback-no-held-out-driven-design
description: "Never modify a catalog rule, gate predicate, or query in response to a held-out CVE failing. Held-out fails are data, not defects."
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Rule:** When a held-out CVE fails calibration, do NOT propose changes to the catalog, gate predicate, sink rules, or query structure that would make it pass. The held-out's purpose is to detect overfitting to the calibration set. Using it to drive design defeats that purpose.

**Why:** In PR 4.6 sign-off (2026-05-19), I:
1. Explicitly flagged the concern in writing: *"I am uneasy about a held-out fail being filed as 'catalog defect, not query defect' — that's the kind of escape hatch that, used twice, erodes the held-out's anti-overfit purpose."*
2. Two responses later, proposed extending `sink-pending-intent-flags` with a dispatch-time `addFlags` pattern, specifically because it would convert held-out CVE-2023-20918 from FAIL to PASS.

User caught it: *"Did we do the unthinkable and made modifications to accomodate the Held out CVE? That's exactly how we will over-fit."*

**The distinction that matters:**
- **In-scope calibration CVE failing:** legitimate driver of catalog/rule/query changes. That's calibration's purpose.
- **Held-out CVE failing:** generalization gap data point. Document it. Do NOT modify design to fix it.

**How to apply:**

1. Before proposing any rule extension, gate-predicate change, or catalog addition, identify which CVE motivated it. If the motivating CVE is held-out, stop. The change is overfitting.

2. Held-out fails are recorded in FOLLOWUP.md as "generalization gap, do not prioritize as a fix" — they may inform future query design only after the held-out has been retired (i.e., moved to in-scope calibration in a later PR, with a fresh held-out replacement).

3. Held-out CVE selection is blind:
   - Pool: corpus CVEs in the target sink class, with cached patches, NOT in any prior calibration set, NOT in any "verified pool" the maintainer or implementing agent has read.
   - Pick: `random.choice()` from the pool, by the implementation agent.
   - Reveal: only after the agent has run validate on it.
   - The picker MUST NOT read the patch before the validate run.

4. If a held-out CVE passes, the query/catalog generalizes. If it fails, the query/catalog has a generalization gap. Both are valid outcomes; both are recorded; neither is a defect to fix in the same PR.

5. To "fix" a held-out fail, the only legitimate move is: re-classify it as in-scope in a FUTURE PR (after it's been used as held-out for at least one PR cycle), with a fresh blind held-out drawn for that next PR.

**Failure mode it prevents:** Catalog/rule/query that passes "5/5 calibration" but actually was tuned 5 times against 5 CVEs that drove every design decision. No generalization signal. Pipeline appears strong on the calibration set and fails on novel bugs in production.

**Self-check before proposing any rule/catalog/query change:** "Which CVE motivated this? Is it held-out? If yes, stop."

Related: [[feedback-verify-before-any-technical-claim]] (same root pattern: I keep losing process discipline that I previously articulated).
