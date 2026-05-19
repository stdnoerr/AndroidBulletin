/**
 * AttackSurface.qll — recognizers for the two exposed-class kinds the
 * sink catalog filters on: AIDL binder Stubs and ContentProvider subclasses.
 *
 * Keep this aligned with absp/sinks/sweep.py::_is_exposed_context — the
 * catalog already enforces this filter, so the CodeQL queries shouldn't
 * widen the scope.
 */

import java

/**
 * Holds if `t` is a (possibly indirect) subclass of an AIDL-generated
 * `*.Stub` class. Aligned with the sweep's check `tail in ("Stub",)`.
 *
 * The AIDL-generated Stub is always a static inner class of the interface,
 * named exactly "Stub". We match on simple name + supertype chain.
 */
predicate extendsAidlStub(RefType t) {
  exists(RefType s |
    s = t.getASupertype+() and
    s.getName() = "Stub" and
    // AIDL Stub classes are static inner types — their enclosing type is
    // the AIDL interface itself (named `I<Service>`). This rules out
    // unrelated classes that happen to be called Stub.
    s.(NestedType).getEnclosingType().getName().regexpMatch("I[A-Z][A-Za-z0-9_]*")
  )
}

/**
 * Holds if `t` is a subclass of `android.content.ContentProvider`.
 */
predicate extendsContentProvider(RefType t) {
  t.getASupertype+().hasQualifiedName("android.content", "ContentProvider")
}

/**
 * Holds if `t` is an exposed class — either an AIDL Stub or ContentProvider
 * subclass. Mirrors the sweep's _is_exposed_context.
 */
predicate isExposed(RefType t) {
  extendsAidlStub(t) or
  extendsContentProvider(t)
}

/**
 * Holds if `m` is a method declared on an exposed class. Excludes abstract
 * methods and methods inherited from the supertype without an override.
 */
predicate isMethodOnExposedClass(Method m) {
  isExposed(m.getDeclaringType()) and
  m.fromSource() and
  not m.isAbstract() and
  exists(m.getBody())
}

/**
 * Holds if `p` is a parameter of a method on an exposed class. This is the
 * canonical source-set for Q1, Q2, Q4, Q5, Q6.
 */
predicate isExposedMethodParameter(Parameter p) {
  isMethodOnExposedClass(p.getCallable())
}

/**
 * Holds if `m` is an override of one of the ContentProvider open methods.
 * Used as Q3's source predicate.
 */
predicate isContentProviderOpenOverride(Method m) {
  extendsContentProvider(m.getDeclaringType()) and
  m.hasName(["openFile", "openAssetFile", "openTypedAssetFile"]) and
  m.fromSource() and
  not m.isAbstract() and
  exists(m.getBody())
}

// ---------------------------------------------------------------------------
// Inlined stub-reaches-untrusted-sink for Q5.
//
// PR3's `binder_stub_reaches_sink` catalog row is emitted at sweep time
// against a single AOSP tag (android-16.0.0_r4). For production runs the
// catalog is correct and cheap. For per-CVE validation DBs at older
// parent SHAs, the catalog's (file, function, lineno) tuples drift out
// of sync with the DB's actual line numbers — `hasBinderStubSummaryRow`
// silently returns empty and Q5 produces zero hits even when the bug
// is present.
//
// This predicate derives the condition directly from the DB. No catalog
// dependency, no version drift. Q5 calls this instead of consulting the
// catalog row, eliminating the false-clean failure mode.
// ---------------------------------------------------------------------------

/**
 * Holds if `e` is one of the path-construction sink shapes that count
 * for Q5's "reaches a sink" condition. Mirrors PR3's `_TYPE_SINK_SHAPES`
 * for the non-summary sink categories that carry an untrusted_params
 * field in the catalog.
 */
private predicate q5InteriorSinkCall(Expr e) {
  // new File(parent, child)
  e instanceof ConstructorCall and
  e.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "File") and
  e.(ConstructorCall).getNumArgument() = 2
  or
  // ParcelFileDescriptor.open(file, mode)
  exists(MethodCall mc | mc = e |
    mc.getMethod().hasName("open") and
    mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "ParcelFileDescriptor")
  )
  or
  // new FileInputStream(path)
  e instanceof ConstructorCall and
  e.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "FileInputStream")
}

/**
 * Holds if `m` is a method on a `*.Stub` class whose body intra-
 * procedurally reaches a path-construction sink call. (Legacy
 * intra-procedural variant — kept for backward compat with code that
 * doesn't need the cross-method analysis. New queries should use the
 * `sinkReachableFromStubUngated` predicate below.)
 */
predicate stubReachesUntrustedSink(Method m) {
  isMethodOnExposedClass(m) and
  extendsAidlStub(m.getDeclaringType()) and
  exists(Expr sink |
    sink.getEnclosingCallable() = m and
    q5InteriorSinkCall(sink)
  )
}

// ---------------------------------------------------------------------------
// Cross-method gate analysis — call-graph reachability + gate gating.
//
// Real Android CVE fixes commonly sit in a CALLER method (e.g., a Stub
// method adds a permission check), while the buggy sink lives in a
// CALLEE method reachable through one or more inter-procedural calls.
// Intra-procedural sink reachability — what Q4/Q5/Q6 used originally —
// misses this entire pattern.
//
// Primitives:
//   methodHasGate(m, kind)            — m's body contains a gate of `kind`.
//   reachableUngatedByKind(m, sink, kind) — there is at least one path
//                                            from m to sink such that NO
//                                            method on the path has a
//                                            gate of `kind`.
//   sinkReachableFromStubUngated(sinkMethod, kind) — some Stub method
//                                            can reach sinkMethod via an
//                                            ungated path of `kind`.
//
// `kind` parameterises which gate family suppresses the path:
//   "auth"       — Q4: authenticatesCaller (perm/UID/owner/uri-perm/
//                  package-ownership/cross-user)
//   "perm_uid"   — Q5: isPermissionOrUidGate
//   "cross_user" — Q6: enforcesCrossUser or verifiesPackageOwnership
//
// Bounded depth: the recursion uses CodeQL's transitive-closure operator
// (no manual depth cap); CodeQL's join planner deduplicates intermediate
// methods so the closure converges. If it runs slow in practice, add a
// per-class scope cap (e.g. only same-project methods).
// ---------------------------------------------------------------------------

import lib.TrustGates
import lib.ControlTransferGates as CTG

/**
 * Holds if `m`'s body contains a gate of the given `kind`. Kinds:
 *   - "auth"             — any caller-authentication gate (Q4)
 *   - "perm_uid"         — permission check or UID gate (Q5)
 *   - "cross_user"       — cross-user or package-ownership gate (Q6)
 *   - "state_perm"       — PR 4.5 state_mutation gate set
 *   - "control_transfer" — PR 4.6 caller-identity-consumption gate
 *                          (`methodConsumesCallerIdentity` — the per-
 *                          method aggregate of `isCallerIdentityConsumed`)
 */
predicate methodHasGate(Method m, string kind) {
  (kind = "auth" or kind = "perm_uid" or kind = "cross_user" or
   kind = "state_perm" or kind = "control_transfer") and
  (
    exists(MethodCall gate | gate.getEnclosingCallable() = m |
      kind = "auth" and authenticatesCaller(gate)
      or
      kind = "perm_uid" and isPermissionOrUidGate(gate)
      or
      kind = "cross_user" and
      (enforcesCrossUser(gate) or verifiesPackageOwnership(gate))
      or
      // PR4.5: state-mutation gate set — wider than perm_uid, includes
      // provider 3-arg, Context.checkPermission(3-arg), @EnforcePermission
      // helpers, checkGrantUriPermission, enforceCallingPackage, isolated-
      // caller exclusions.
      kind = "state_perm" and isStateMutationGate(gate)
    )
    or
    // UID-comparison expressions live as Expr, not MethodCall.
    (kind = "auth" or kind = "perm_uid" or kind = "state_perm") and
    exists(Expr e | e.getEnclosingCallable() = m and isUidGateExpr(e))
    or
    // PR 4.6: caller-identity consumption. The CT gate predicate is
    // per-(method, sink); we lift it to method level by saying the
    // method has a gate if at least one sink in it is consumed.
    kind = "control_transfer" and CTG::methodConsumesCallerIdentity(m)
  )
}

/**
 * Direct call-graph edge: `caller` has a method-call to `callee`.
 */
private predicate directCallEdge(Method caller, Method callee) {
  exists(MethodCall mc |
    mc.getEnclosingCallable() = caller and
    mc.getMethod() = callee and
    callee.fromSource() and
    exists(callee.getBody())
  )
}

/**
 * Holds if there is at least one method-call chain `caller -> ... -> sink`
 * such that NO method on the chain (inclusive of both endpoints) has a
 * gate of `kind`.
 *
 * Universal "every path gated" would be the dual — but for ATTACK
 * detection we need existence: if ANY path is ungated, the user can
 * take it. Hence "exists ungated path".
 */
predicate reachableUngatedByKind(Method caller, Method sink, string kind) {
  (kind = "auth" or kind = "perm_uid" or kind = "cross_user" or
   kind = "state_perm" or kind = "control_transfer") and
  (
    caller = sink and not methodHasGate(caller, kind)
    or
    exists(Method intermediate |
      not methodHasGate(caller, kind) and
      directCallEdge(caller, intermediate) and
      reachableUngatedByKind(intermediate, sink, kind)
    )
  )
}

/**
 * Holds if some Stub-extending method on an exposed class can reach
 * `sinkMethod` via at least one ungated path of `kind`. The Stub
 * method itself must also be ungated (otherwise the gate on the
 * Stub method already suppresses the call).
 */
predicate sinkReachableFromStubUngated(Method sinkMethod, string kind) {
  exists(Method stubMethod |
    isMethodOnExposedClass(stubMethod) and
    extendsAidlStub(stubMethod.getDeclaringType()) and
    reachableUngatedByKind(stubMethod, sinkMethod, kind)
  )
}

/**
 * PR4.5 variant: Stub-OR-ContentProvider entry point. SM1 needs CP
 * subclasses too (CVE-2024-43089's MediaProvider rename fix lives on
 * a `ContentProvider` subclass that's not an AIDL Stub).
 */
predicate sinkReachableFromExposedUngated(Method sinkMethod, string kind) {
  exists(Method entry |
    isMethodOnExposedClass(entry) and
    reachableUngatedByKind(entry, sinkMethod, kind)
  )
}

/**
 * Q4-specific source predicate: a Stub method that clears calling
 * identity WITHOUT first calling any authenticatesCaller gate. Used
 * as the "stub method" side of `sinkReachableFromStubUngated` for Q4.
 */
predicate isQ4UnauthenticatedStub(Method m) {
  isMethodOnExposedClass(m) and
  extendsAidlStub(m.getDeclaringType()) and
  exists(MethodCall clearCall |
    clearCall.getEnclosingCallable() = m and
    isClearCallingIdentityCall(clearCall) and
    not exists(MethodCall gate |
      gate.getEnclosingCallable() = m and
      authenticatesCaller(gate) and
      gate.getLocation().getStartLine() <= clearCall.getLocation().getStartLine()
    )
  )
}

/**
 * Q4 variant: sink reachable from a Q4-unauthenticated Stub via an
 * ungated path (gate kind = "auth").
 */
predicate sinkReachableFromQ4Stub(Method sinkMethod) {
  exists(Method stubMethod |
    isQ4UnauthenticatedStub(stubMethod) and
    reachableUngatedByKind(stubMethod, sinkMethod, "auth")
  )
}
