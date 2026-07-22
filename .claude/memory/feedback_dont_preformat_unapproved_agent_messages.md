---
name: feedback-dont-preformat-unapproved-agent-messages
description: "For any change that affects calibration (catalog rules, gate predicate, query structure, held-out selection), do not include a preformatted \"tell the agent exactly this\" block until the user has explicitly approved the scope."
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

**Rule:** Reserve "tell the agent exactly this:" preformatted handoff blocks for changes the user has explicitly approved. For calibration-affecting design decisions, describe the proposal in chat *without* a copy-pasteable agent message, until the user confirms the scope. The user uses these blocks verbatim; anything in the block ships.

**Why:** In PR 4.6.2 planning, the user said *"I am thinking of adding the activitystarter to 4.6.2"* — direction, not approval. I responded with a refined proposal that included BOTH the legitimate ActivityStarter sink addition AND an addFlags dispatch-time rule extension that targeted held-out CVE-2023-20918. The user pasted the message to the agent. By the time the user caught the held-out overfitting issue, the agent had implemented both items.

User: *"Too late, the agent has done that work already."*

The damage was not the proposal — proposals can be revised. The damage was that my preformatted agent message bypassed user review by being too easy to forward.

**How to apply:**

1. Two-step protocol for calibration-affecting changes:
   - **Step 1 (always):** describe the proposed change in chat prose with explicit calibration impact: which calibration CVEs it affects, which held-out CVE it touches, whether the motivating CVE is in-scope or held-out.
   - **Step 2 (only after explicit user "go"):** preformatted agent message.

2. User signals that count as "explicit go":
   - "Tell the agent X"
   - "Send this to the agent"
   - "Go"
   - "Approved, send it"
   - "Do it"
   Direct verbatim authorization, not directional musing.

3. User signals that DO NOT count as "explicit go":
   - "I am thinking of..."
   - "What if we..."
   - "Could we..."
   - Any question about an approach
   - Silence
   - Acknowledgment without action

4. The calibration-impact header — required in step 1 — has this shape:
   ```
   Calibration impact:
   - Affected calibration CVEs: <list>
   - Affected held-out CVE: <name or "none">
   - Motivating CVE class: in-scope | held-out | none
   - If held-out is motivating: STOP. See [[feedback-no-held-out-driven-design]].
   ```

5. For non-calibration changes (e.g. infrastructure refactor, test additions, FOLLOWUP edits, documentation), the two-step protocol is optional — preformatted agent messages are fine.

**Failure mode it prevents:** Cascading overfitting via fast agent-handoff. The user catches design errors by reading my analysis; if my analysis is encoded into an agent-ready block before the user has digested it, the agent ships the error before the user can intervene.

Related: [[feedback-no-held-out-driven-design]] (what the unapproved scope was, in PR 4.6.2's case), [[feedback-verify-before-any-technical-claim]] (same root pattern: fast plausible response without the discipline check).
