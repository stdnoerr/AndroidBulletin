---
name: feedback-verify-before-any-technical-claim
description: "Before any technical claim about a CVE, query, fix mechanism, or pipeline failure root cause, read the artifact that determines it. Speculation is the failure mode."
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Rule:** Generalizes [[feedback-verify-patches-before-briefs]] beyond brief-writing. Any technical claim about a CVE, a query result, a fix mechanism, the root cause of a failure, or the predicted effect of a change MUST be grounded in a specific artifact (patch, SARIF, catalog row, CodeQL output, source file) that I have actually read. If I haven't read it, the claim is a hypothesis and must be labeled as such.

**Why:** This failure mode has cost real time across the AndroidBulletin pipeline. Examples in 2026-05:
- PR 4 v1-v3: predicted Q4/Q5/Q6 would calibrate against file/URI sinks without verifying the calibration CVEs sink into file/URI ops. Three 0/4 smoke cycles before the multi-catalog pivot.
- PR 4.5 brief: claimed 4 of 5 calibration CVEs' gate idioms without reading the `+` lines. Maintainer caught it manually.
- PR 4.6 brief: invented method names (`validateOriginatingProcess`), invented perms (`KILL_BACKGROUND_PROCESSES_ALL_APPS`), assigned wrong caller class (`isCallerSystemUi` instead of `isCallerRecents`). Three errors in one brief from speculation.
- PR 4.6 sign-off: predicted path-problem reformulation would fix CVE-2025-48627. Did not check whether the catalog even contained ActivityStarter rows (it didn't). Cost the agent a full path-problem refactor cycle to discover the real root cause was a catalog miss.

User's exact words: *"you keep missing it and it is costing precious time."*

**How to apply:**

For "why did X fail?" / "will Y fix X?" questions, before responding:

1. Name the artifact that determines the answer. Examples:
   - "Why did CT1 miss CVE-Z?" → SARIF for that CVE + catalog rows for that sink class.
   - "Will path-problem fix this?" → Check the call graph: does the entry method have a reachable catalog sink at all? If not, path-problem is irrelevant.
   - "What's the gate idiom in this CVE?" → Read the `+` lines of the fix commit.
   - "Will this rule extension catch CVE-Z?" → Does the actual sink expression in the buggy code match the proposed pattern?

2. Read the artifact. Cached patches at `data/manifest_cache/patches/...`. SARIFs at `data/calibration_scratch/sarif_*`. Catalog at `data/sinks-*.json`. Source at the repo's AOSP checkout.

3. If reading is infeasible in the moment (artifact not cached, large search), explicitly label the response as "hypothesis — agent should verify by reading <specific file>". Never present a hypothesis as a conclusion.

4. Every technical claim in chat or in a brief carries a citation: patch SHA + `+`-line excerpt, OR file:line, OR SARIF row ID, OR catalog row count. No bare assertions.

**Failure mode it prevents:** Plausible-sounding but wrong claims that cost the implementation agent a full work cycle to disprove. The agent's diagnostic discipline (run-observe-trace) is the safety net catching my misses; I should be doing that work upstream so the safety net isn't load-bearing.

**Self-check before sending a response:** "What did I actually read to write this? If nothing, why am I confident?"

Related: [[feedback-verify-patches-before-briefs]] (specific instance for gate-shape claims in briefs), [[feedback-catalog-by-gated-op]] (same root cause: speculation instead of reading).
