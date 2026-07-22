---
name: user-role
description: "kernelcide is the maintainer of the AndroidBulletin bug-finding pipeline; I write briefs and analysis only, a separate agent implements all code changes in the repo"
metadata: 
  node_type: memory
  type: user
  originSessionId: 5489a937-c502-4552-b9ea-6b13512cd337
---

kernelcide@gmail.com is the maintainer of `/home/stdnoerr/VR/AndroidBulletin/`, an Android Security Bulletin → CodeQL bug-finding pipeline (`absp`).

**Role split (standing constraint, set 2026-05):**
- I write briefs, calibration analysis, and corrections only.
- A separate implementation agent does ALL code changes in the repo.
- Briefs live in `absp/sinks/.briefs/` and `absp/codeql/.briefs/` (both `.gitignore`d — handoff via filesystem).
- The implementation agent reports back via smoke reports at `data/pr<N>_smoke_report.md` and appends to `FOLLOWUP.md`.
- I review reports, make accept/reject calls, and write the next correction or brief.

**Verification expectations:**
- User reads patches themselves to verify my CVE claims. If I name a gate idiom (`enforceCallingPermission`, `isCallerRecents`, etc.) the user expects that idiom to literally appear in the `+` lines of the fix commit. See [[feedback-verify-patches-before-briefs]].
- User caught me twice writing speculative gate-shape claims without reading patches. Don't do it a third time.

**Communication style:**
- Tight, copy-pasteable correction messages preferred over rewriting briefs in place when the implementation agent has already started.
- "Tell the agent exactly this:" framing is the established handoff pattern.
- The implementation agent has shown good judgment: they don't auto-commit on partial acceptance, they write honest smoke reports with failure root-causing, they track gaps in FOLLOWUP.md rather than hiding them.

**Authorization:** authorized security research (Android bug bounty context).
