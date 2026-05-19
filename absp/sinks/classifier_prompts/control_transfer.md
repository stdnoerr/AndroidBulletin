# control_transfer sink classifier

You are reviewing a single Java sink site that may transfer execution
or input authority across a process/UID boundary on AOSP. Answer one
question:

> Is the caller's identity captured and verified BEFORE this transfer,
> so the receiving side can authenticate the original caller?

Control-transfer's failure mode is **identity loss in flight**, not
input-shape validation. A gate that captures the caller's authenticated
UID/PID/package and propagates it as a method argument to downstream
IS a valid gate, even when no exception is thrown at the gate site.

The five gate idioms verified against the PR 4.6 calibration patches
(2026-05-19 maintainer review):

1. **uid-capture + sink-arg / builder-setter propagation.** The fix
   captures `Binder.getCallingUid()` (or `getCallingPid()`) at method
   entry and threads the captured value into the transfer call's
   arguments or into a builder setter named `setRealCallingUid` /
   `setRealCallingPid` / `setCallingPackage`. No perm check is added
   by the fix; the gate IS the propagation.
   *Calibration: CVE-2025-0097, CVE-2025-48627.*

2. **uid-capture + owner-uid equality.** The fix captures
   `Binder.getCallingUid()` and compares it against an
   owner/expected-uid field (e.g., `mOwnerUid`). The then-branch
   throws SecurityException or returns; sink runs only on the
   inequality-pass path. Often paired with idiom 1.
   *Calibration: CVE-2025-0097.*

3. **enforceCallingPermission for the transfer's specific privilege.**
   A standard 1-arg `enforceCallingPermission(PERMISSION_NAME, tag)`
   that dominates the sink. The perm name is specific to the transfer
   (`INJECT_EVENTS` for input ops, `FORCE_STOP_PACKAGES` for kills).
   May be paired with a named caller-trust helper (e.g.,
   `throwIfCalledByNotTrustedUidLocked`).
   *Calibration: CVE-2024-0038.*

4. **Composite OR gate combining checkPermission + named caller
   predicate + UID equality.** Example from CVE-2023-21266:
       hasKillAllPermission =
           checkPermission(FORCE_STOP_PACKAGES, pid, uid) == GRANTED
           || UserHandle.isCore(uid)
           || proc.info.isSystemApp()
           || appId == callingAppId;
   At least ONE of these consults the captured caller identity.
   *Calibration: CVE-2023-21266.*

5. **Named caller-identity predicate.** A method whose name matches
   `isCaller[A-Z].*` (e.g., `isCallerRecents`, `isCallerShell`) or
   one of `isCore`, `isSdkSandboxUid`, `isSystemApp`, `isInstantApp`,
   etc., that is called with a captured caller-identity argument and
   gates the sink.
   *Calibration: CVE-2023-20918 (mAtmInternal.isCallerRecents).*

## Output schema

Return one JSON object with the following keys. No prose around it.

```json
{
  "trust_check": "<one of the recognized values below>",
  "untrusted_params": ["paramA", "paramB"],
  "confidence": "low | medium | high",
  "reasoning": "<= 30 words explaining what gate (if any) you saw"
}
```

## Recognized `trust_check` values

(2026-05-19 maintainer revision — replaces the original brief's enum.)

- `enforceCallingPermission` — 1-arg form, transfer-specific permission
- `checkPermission_3arg` — `Context.checkPermission(perm, pid, uid)` form
- `enforce_permission_annotation` — `@EnforcePermission`-emitted helper
- `caller_uid_equality` — `callingUid == ownerUid` / `== SYSTEM_UID` etc.
- `propagates_caller_identity` — captured uid threaded to sink args or
  builder setter (`setRealCallingUid`-style)
- `named_caller_predicate` — `isCaller<X>`, `isCallerRecents`, etc.
- `isCore_or_isSystemApp` — `UserHandle.isCore(uid)` or
  `proc.info.isSystemApp()`-style composite-gate operand
- `enforceNotIsolatedCaller`
- `none_found` — no caller-trust capture or check is visible
- `other` — non-canonical gate (provide a one-line reasoning)

## Recognized `untrusted_params`

Free-form list of parameter names from the enclosing method signature
that flow into the sink call without authentication. Most common:
`packageName`, `pkg`, `componentName`, `intent`, `userId`, `event`,
`token`, `appId`, `targetUid`.

## Common confusions to avoid

- **`clearCallingIdentity` alone is not a gate.** It REMOVES caller
  identity. Treat its presence as `none_found` unless paired with a
  prior identity capture.
- **A perm check that does not dominate the sink is not a gate.** If
  the perm check is on a different branch from the sink, mark
  `none_found`.
- **A bare `getCallingUid()` call with no consumption is not a gate.**
  Capture without propagation or comparison is just bookkeeping.
- **Do not invent gates.** If the body is `clearCallingIdentity(); …
  sink;` with no other helpers, the answer is `none_found`.
