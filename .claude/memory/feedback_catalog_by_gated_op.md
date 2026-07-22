---
name: feedback-catalog-by-gated-op
description: "Catalog assignment (file_uri vs state_mutation vs control_transfer vs info_disclosure) is determined by what operation the new check guards, NOT by the patch file path or the surrounding service class"
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Rule:** When assigning a CVE to a sink-class catalog, ask "what operation does the newly-added permission/identity check sit above?", not "what service does this file implement?".

**Why:** In PR 4.5 I added CVE-2024-43089 to `state_mutation` calibration because the patch touches `MediaProvider.java` — a service I associate with "state". The actual fix added `enforceCallingPermission(uri, extras, true)` *immediately above a file-rename helper call*. The gated operation is a file rename = file_uri class, not state_mutation. The CVE failed calibration and had to be moved to a future `file_uri` write-action variant (tracked in FOLLOWUP.md).

The same misclassification was the root cause of PR 4's original Q4/Q5/Q6 0/4 smoke failures: I picked CVEs from "AMS.java" and "AccessibilityManagerService.java" assuming "anything in a system service is state-mutation-class", but the operations being protected were touch input transfer (control_transfer), input event injection (control_transfer), and profiling (control_transfer).

**How to apply:**
- For each calibration CVE, write out: "the new check sits immediately before a call to `<method>(<args>)`. That method's *semantic operation* is ___."
- Match `___` to the catalog definitions in the multi-catalog pivot brief (file_uri = file/URI read/write; state_mutation = privileged state write; control_transfer = privileged execution/input/intent dispatch; info_disclosure = cross-package data read).
- If the operation is ambiguous (e.g., MediaProvider rename mutates both a file AND a DB record), pick the catalog whose *gate idiom* matches the fix — for 43089 the gate was `enforceCallingPermission` on a URI, which is a file_uri gate; the SM1 gate set would have needed broader URI handling that wasn't there.
- File path / surrounding class is signal but not authority. The verb at the gated call site is the authority.

**Failure mode it prevents:** A CVE in the wrong catalog produces a calibration FAIL that looks like a query bug but is actually a category error. Two PRs in a row (PR 4 original, PR 4.5) burned cycles on this.

Related: [[feedback-verify-patches-before-briefs]] (same root cause: speculating instead of reading patches).
