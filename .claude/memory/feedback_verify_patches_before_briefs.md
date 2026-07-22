---
name: feedback-verify-patches-before-briefs
description: "Before writing any gate-shape, sink-shape, or fix-idiom claim about a CVE, read the actual + lines of the fix commit. Do not infer from commit subject, file path, or grep hits."
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Rule:** Every gate idiom, sink name, fix shape, or "this CVE is class X" claim in a brief or correction message must be transcribed from the `+` lines of the actual fix patch. Never inferred from commit subjects, file paths, CVE descriptions, or grep-mined regex hits.

**Why:** I made this mistake repeatedly in the AndroidBulletin pipeline:
- PR 4.5 brief: claimed CVE-2024-34738 uses `verifyIncomingOp` (actually `Context.checkPermission` 3-arg); claimed CVE-2022-20455 adds a check (it doesn't — changes which package is trusted); claimed CVE-2023-20919 is state mutation (it's a Settings read workaround); claimed CVE-2024-31319's gate is `verifyPrivilegedListenerUriPermission` (it's a wrapper calling `checkGrantUriPermission`).
- PR 4.6 brief: invented method `validateOriginatingProcess` (no such method); claimed CVE-2023-20918's gate is `isCallerSystemUi` (actually `isCallerRecents`); claimed CVE-2023-21266 adds a new permission `KILL_BACKGROUND_PROCESSES_ALL_APPS` (no new perm; uses existing `FORCE_STOP_PACKAGES`).

User's exact words: **"You have made this mistake too many times now."**

**How to apply:**
- For each CVE referenced in a brief/correction: `grep '^[+-]' data/manifest_cache/patches/<project>/<sha>.patch | head -120` and read the output before writing anything about that CVE.
- If a patch isn't cached, the CVE isn't usable for calibration. Don't speculate from CVE description.
- When transcribing into a brief, quote the `+` line verbatim (line marker preserved) so the implementation agent can verify.
- If multiple gate idioms appear across calibration CVEs, build a verified mapping table BEFORE writing the gate predicate spec. Don't invent a synthesizing predicate first and then look for CVEs that fit.

**Failure mode it prevents:** A gate predicate spec calibrated against the wrong gate idioms produces a query that fails calibration smoke at 0/N. This was the root cause of PR 4's three rebuild cycles before the multi-catalog pivot.

Related: [[feedback-catalog-by-gated-op]]
