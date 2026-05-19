/**
 * ControlTransferGates.qll — PR 4.6 unified gate predicate for the
 * control_transfer sink class.
 *
 * Background. Unlike file_uri (PR 4) and state_mutation (PR 4.5) where
 * the gate is "a recognised authority check exists on the path", the
 * five verified calibration patches for control_transfer use FIVE
 * distinct gate idioms that do not factor into a single Trust-style
 * presence check:
 *
 *   CVE-2025-0097  uid-capture + propagate-to-sink-arg + owner-uid equality
 *                  (EmbeddedWindowController.transferToHost)
 *   CVE-2024-0038  enforceCallingPermission (INJECT_EVENTS) + named helper
 *                  throwIfCalledByNotTrustedUidLocked
 *   CVE-2025-48627 uid-capture + propagate-to-builder setter
 *                  (setRealCallingUid / setRealCallingPid); NO perm check
 *   CVE-2023-21266 composite OR gate: checkPermission(perm,pid,uid) ||
 *                  UserHandle.isCore(uid) || proc.info.isSystemApp() ||
 *                  appId == callingAppId
 *   CVE-2023-20918 named caller-identity predicate
 *                  (mAtmInternal.isCallerRecents(getCallingUid()))
 *
 * Per maintainer instruction (2026-05-19 CT correction), CT collapses
 * to a single query CT1 whose gate predicate consumes these idioms in
 * one disjunction. The brief's earlier CT2 / CT3 split is dropped.
 *
 * Implementation note. The original sketch used `localFlow` for several
 * branches. We adopt the brief's "what to watch §1" fallback — coarser
 * BB-dominance instead of localFlow — because Q1.b's PathGraph variant
 * OOMed on a smaller corpus and the gate set is tight enough that
 * dominance-only is FP-bounded for the calibration. Branches that
 * inherently need arg-flow ((c) sink-arg, (e) builder-arg) handle the
 * local-var capture case by lifting it into `isCallerIdentityExpr`
 * itself, so a `VarAccess` to a local that was initialised from a
 * Binder.get* call counts as a caller-identity expression.
 */

import java
import semmle.code.java.controlflow.Dominance

/**
 * Holds if `e` is a caller-identity expression — either a direct
 * `Binder.get*` call or a read of a local variable that was initialised
 * (transitively) from one. This is the "captured to local var" case
 * that all five calibration idioms hit.
 */
predicate isCallerIdentityExpr(Expr e) {
  // Direct: android.os.Binder.getCalling{Uid,Pid,UidOrThrow,...}
  exists(MethodCall mc | mc = e |
    mc.getMethod().getName() in [
      "getCallingUid", "getCallingPid", "getCallingUidOrThrow",
      "getCallingIdentity", "getCallingUserHandle",
      "getCallingAppId"
    ] and
    mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "Binder")
  )
  or
  // VarAccess to a local that was initialised from a caller-identity expr.
  // Handles `int callingUid = Binder.getCallingUid(); ... callingUid` —
  // both the call site AND the VarAccess count as caller-identity.
  exists(LocalVariableDecl lv, LocalVariableDeclExpr decl, Expr init |
    e = lv.getAnAccess() and
    decl.getVariable() = lv and
    init = decl.getInit() and
    isCallerIdentityExpr(init)
  )
  or
  // VarAccess to a parameter named with a caller-identity convention.
  // CVE-2025-0097's `transferToHost(int callingUid, ...)` has the
  // captured UID handed to the helper as a parameter; treating the
  // parameter access as caller-identity lets CT1 see propagation
  // across method boundaries without needing inter-procedural flow.
  exists(Parameter p |
    e = p.getAnAccess() and
    p.getName().regexpMatch("(?i)(?:orig)?calling(?:Uid|Pid|AppId|Identity|UserHandle)")
  )
}

/**
 * Helper — method calls that count as "permission-style" gate checks.
 * Used by branch (a).
 */
private predicate isPermCheckCall(MethodCall mc) {
  mc.getMethod().getName() in [
    "enforceCallingPermission", "enforceCallingOrSelfPermission",
    "checkCallingPermission", "checkCallingOrSelfPermission",
    "checkPermission", "enforcePermission",
    "enforceNotIsolatedCaller"
  ]
  or
  // AIDL @EnforcePermission expands to *_enforcePermission helpers.
  mc.getMethod().getName().matches("%_enforcePermission")
}

/**
 * Helper — "named caller-identity predicates". Used by branch (d).
 * isCaller<X> (mAtmInternal.isCallerRecents etc.), plus UserHandle.isCore,
 * Process.isSdkSandboxUid, and the isSystem* family that appears in
 * CVE-2023-21266's composite gate.
 */
private predicate isNamedCallerPredicateCall(MethodCall mc) {
  mc.getMethod().getName().regexpMatch("isCaller[A-Z].*")
  or
  mc.getMethod().getName() in [
    "isCore", "isSdkSandboxUid", "isIsolatedUid",
    "isSystemApp", "isPlatformSigned", "isSignedWithPlatformKey",
    "isSameApp", "isInstantApp"
  ]
}

/**
 * Helper — "real caller" builder setters that propagate the captured
 * UID/PID into a downstream construction (CVE-2025-48627).
 */
private predicate isCallerPropagationSetterCall(MethodCall mc) {
  mc.getMethod().getName().regexpMatch("setRealCalling.*")
  or
  mc.getMethod().getName().regexpMatch("setCalling(?:Uid|Pid|AppId|Identity|Package)")
}

/**
 * Branch (a): a permission-check call dominates the sink AND either
 * (i) one of its arguments is a caller-identity expression (CVE-2023-21266
 * pattern: `checkPermission(perm, callingPid, callingUid)`), or
 * (ii) the dominance alone is enough (CVE-2024-0038 pattern:
 * `enforceCallingPermission(INJECT_EVENTS, tag)` doesn't reference the
 * captured uid by value).
 */
private predicate branchPermCheckDominates(Method enclosing, MethodCall sink) {
  exists(MethodCall check |
    check.getEnclosingCallable() = enclosing and
    isPermCheckCall(check) and
    dominates(check.getControlFlowNode(), sink.getControlFlowNode())
  )
}

/**
 * Branch (b): a caller-identity expression is compared in an equality
 * test whose containing if-statement dominates the sink. Captures
 * CVE-2025-0097's `if (callingUid != ew.mOwnerUid) throw ...` pattern.
 */
private predicate branchEqualityDominates(Method enclosing, MethodCall sink) {
  exists(EqualityTest eq, Expr op, IfStmt ifs |
    eq.getEnclosingCallable() = enclosing and
    op = eq.getAnOperand() and
    isCallerIdentityExpr(op) and
    ifs.getCondition().getAChildExpr*() = eq and
    dominates(ifs.getControlFlowNode(), sink.getControlFlowNode())
  )
}

/**
 * Branch (c): a caller-identity expression is passed directly as an
 * argument to the sink call. CVE-2025-0097's `transferToHost(callingUid,
 * ...)` and CVE-2025-48627's `setRealCallingUid(origCallingUid)` both
 * match here (the setter case also matches branch (e); harmless overlap).
 *
 * No dominance requirement — the very act of passing the captured UID
 * to the sink is the propagation that authenticates the receiving side.
 */
private predicate branchSinkArgDirect(Method enclosing, MethodCall sink) {
  sink.getEnclosingCallable() = enclosing and
  exists(Expr arg | arg = sink.getAnArgument() | isCallerIdentityExpr(arg))
}

/**
 * Branch (d): a named caller-identity predicate (isCallerRecents,
 * isCore, isSystemApp, etc.) is called with a caller-identity argument
 * AND dominates the sink. CVE-2023-20918:
 *   if (mAtmInternal.isCallerRecents(Binder.getCallingUid())) { ... sink }
 * and CVE-2023-21266's composite gate:
 *   PERMISSION_GRANTED == checkPermission(...) ||
 *   UserHandle.isCore(callingUid) || proc.info.isSystemApp() || ...
 */
private predicate branchNamedPredicateDominates(Method enclosing, MethodCall sink) {
  exists(MethodCall pred |
    pred.getEnclosingCallable() = enclosing and
    isNamedCallerPredicateCall(pred) and
    (
      // Predicate consumes captured caller identity directly...
      exists(Expr arg | arg = pred.getAnArgument() | isCallerIdentityExpr(arg))
      or
      // ...or the predicate is no-arg / pulls callerUid from the
      // surrounding scope itself (e.g., `proc.info.isSystemApp()`
      // where `proc` was looked up from `mPidsSelfLocked.get(callingPid)`).
      // We accept this with dominance alone — the gate semantics are
      // satisfied by "the predicate ran before the sink and reflects
      // caller authority".
      pred.getNumArgument() = 0
    ) and
    dominates(pred.getControlFlowNode(), sink.getControlFlowNode())
  )
}

/**
 * Branch (e): a caller-identity expression is consumed by a
 * setRealCalling* / setCalling* builder setter. CVE-2025-48627's fix
 * idiom — the bug was synthesising the real-calling-uid from
 * `r.launchedFromUid`; the fix wires it from the actual `Binder.getCallingUid()`.
 *
 * No sink dominance — the setter call IS the gate; the downstream
 * activity-start consumes the configured builder.
 */
private predicate branchBuilderSetter(Method enclosing, MethodCall sink) {
  sink.getEnclosingCallable() = enclosing and
  exists(MethodCall setter |
    setter.getEnclosingCallable() = enclosing and
    isCallerPropagationSetterCall(setter) and
    exists(Expr arg | arg = setter.getAnArgument() | isCallerIdentityExpr(arg))
  )
}

/**
 * Unified gate predicate. CT1 fires only when this predicate does NOT
 * hold for any sink in the chain.
 *
 * The predicate captures: in `enclosing` there is some control flow by
 * which the caller's identity is either authenticated (branches a, b,
 * d) or propagated to the sink/builder for downstream authentication
 * (branches c, e).
 */
predicate isCallerIdentityConsumed(Method enclosing, MethodCall sink) {
  sink.getEnclosingCallable() = enclosing and
  (
    branchPermCheckDominates(enclosing, sink) or
    branchEqualityDominates(enclosing, sink) or
    branchSinkArgDirect(enclosing, sink) or
    branchNamedPredicateDominates(enclosing, sink) or
    branchBuilderSetter(enclosing, sink)
  )
}

/**
 * Holds if `m` exhibits at least one gate IDIOM at the method-body
 * level — used by CT1's call-graph closure to decide whether a path
 * through `m` is suppressed (`methodHasGate(m, "control_transfer")`).
 *
 * Distinct from `isCallerIdentityConsumed(m, sink)` (the per-sink
 * predicate above) because:
 *
 *   - The per-sink form's branch (c) "callerExpr is passed as sink
 *     argument" trivially fires on *any* MethodCall that happens to
 *     receive `callingUid` (e.g. `Log.d(tag, "uid=" + callingUid)`
 *     or `UserHandle.formatUid(tag, callingUid)`). Aggregating
 *     per-sink → per-method via existential quantification turns
 *     that into a false-positive gate: any method that uses
 *     callingUid for logging/formatting becomes "gated" and the
 *     call-graph reachability stops at it.
 *
 *   - The actual *gate* idioms are method-level: a perm check exists
 *     somewhere in the body, OR an equality-test guard exists, OR a
 *     named caller predicate is called, OR a builder setter for
 *     real-calling-* runs.
 *
 * Branch (c) is therefore deliberately excluded from the per-method
 * form. The per-sink form (`isCallerIdentityConsumed`) keeps all
 * five branches for the path-level verdict at the sink-emit site.
 *
 * Verified false-positive case the per-sink aggregate produced
 * (PR 4.6.2 diagnostic, pre-fix DB for CVE-2023-20918):
 *
 *   PendingIntentRecord.sendInner body contains
 *     UserHandle.formatUid(tag, callingUid)
 *   which is a logging helper — NOT a gate. The per-sink aggregate
 *   fired branch (c) on that MethodCall, marked sendInner "gated",
 *   and the path-graph excluded it as a source even though the
 *   ungated dispatch-time `addFlags(opts.getPendingIntentLaunchFlags())`
 *   was right below.
 */
predicate methodConsumesCallerIdentity(Method m) {
  exists(Expr callerExpr |
    callerExpr.getEnclosingCallable() = m and
    isCallerIdentityExpr(callerExpr)
  ) and
  (
    // (a) perm-check call exists in body
    exists(MethodCall check |
      check.getEnclosingCallable() = m and
      isPermCheckCall(check)
    )
    or
    // (b) equality test of caller-identity inside an if-condition
    exists(EqualityTest eq, IfStmt ifs |
      eq.getEnclosingCallable() = m and
      ifs.getCondition().getAChildExpr*() = eq and
      isCallerIdentityExpr(eq.getAnOperand())
    )
    or
    // (d) named caller predicate consuming caller-identity in body
    exists(MethodCall pred |
      pred.getEnclosingCallable() = m and
      isNamedCallerPredicateCall(pred) and
      (
        exists(Expr arg | arg = pred.getAnArgument() and isCallerIdentityExpr(arg))
        or pred.getNumArgument() = 0
      )
    )
    or
    // (e) setRealCalling* / setCalling* consuming caller-identity
    exists(MethodCall setter |
      setter.getEnclosingCallable() = m and
      isCallerPropagationSetterCall(setter) and
      exists(Expr arg | arg = setter.getAnArgument() and isCallerIdentityExpr(arg))
    )
  )
}
