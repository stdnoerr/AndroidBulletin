/**
 * TrustGates.qll — recognizers for caller-trust gates that, if present
 * along the data-flow path from source to sink, suppress a finding.
 *
 * Every gate function this module misses becomes a false positive in PR4's
 * output. Treat additions to this file as the primary lever for tuning FP
 * rate. Read the fix commit for every calibration CVE the queries are
 * supposed to catch, and add every check function the fix introduced.
 *
 * Five gate families:
 *   1. Permission strings:    enforceCallingPermission, checkCallingPermission,
 *                             enforceCallingOrSelfPermission, etc.
 *   2. UID identity:          Binder.getCallingUid() == SYSTEM_UID family.
 *   3. PM-style owner checks: assertCallerIsOwnerOrRoot, assertCallerIsOwnerRootOrVerifier.
 *   4. URI permission:        checkCallingUriPermission, enforceTree, AppOps grants.
 *   5. Cross-user:            enforceCrossUserPermission, isSameProfileGroup, mPackageManager
 *                             ownership checks for cross-user/cross-package.
 *
 * Plus @EnforcePermission annotations which expand to super.X_enforcePermission()
 * calls in the AIDL-generated dispatch.
 */

import java

/**
 * Family 1 — explicit Context.enforce/check*Permission family. Names from
 * android.content.Context + ActivityManager.checkComponentPermission.
 */
predicate isPermissionCheckCall(MethodCall mc) {
  mc.getMethod().hasName([
    "enforceCallingPermission",
    "enforceCallingOrSelfPermission",
    "enforcePermission",
    "checkCallingPermission",
    "checkCallingOrSelfPermission",
    "checkPermission",
    "checkComponentPermission",
    "enforceComponentPermission"
  ])
}

/**
 * Family 2 — UID identity comparisons. Binder.getCallingUid() compared
 * against SYSTEM_UID, ROOT_UID, SHELL_UID, or against a captured
 * package-owner UID.
 */
predicate isUidGateExpr(Expr e) {
  // Direct comparison: Binder.getCallingUid() == SYSTEM_UID
  exists(EQExpr eq, MethodCall gc |
    eq = e and
    gc = eq.getAChildExpr() and
    gc.getMethod().hasName("getCallingUid") and
    gc.getMethod().getDeclaringType().hasQualifiedName("android.os", "Binder")
  )
  or
  // Field access of *_UID compared via == or !=
  exists(BinaryExpr be, FieldRead fr |
    be = e and
    fr = be.getAChildExpr() and
    fr.getField().getName().regexpMatch(".*_UID$|^SYSTEM_UID$|^ROOT_UID$|^SHELL_UID$")
  )
}

/**
 * Family 3 — PM-style owner assertions. PackageInstallerSession + friends.
 */
predicate isOwnerAssertionCall(MethodCall mc) {
  mc.getMethod().hasName([
    "assertCallerIsOwnerOrRoot",
    "assertCallerIsOwnerRootOrVerifier",
    "assertCallerIsOwnerOrSystem",
    "assertCallerIsOwner"
  ])
}

/**
 * Family 4 — URI permission gates used by ContentProvider#openFile family.
 * `enforceTree(uri)` is DocumentsProvider-specific. checkCallingUriPermission
 * + checkUriPermission are the general ContentResolver path.
 */
predicate isUriPermissionGateCall(MethodCall mc) {
  mc.getMethod().hasName([
    "checkCallingUriPermission",
    "checkUriPermission",
    "enforceCallingUriPermission",
    "enforceUriPermission",
    "enforceWritePermissionInner",
    "enforceReadPermissionInner",
    "enforceTree"
  ])
}

/**
 * Family 5 — cross-user/cross-package gates.
 */
predicate isCrossUserGateCall(MethodCall mc) {
  mc.getMethod().hasName([
    "enforceCrossUserPermission",
    "enforceCrossUserOrProfilePermission",
    "enforceShellPermissions",
    "enforceShellOrRoot",
    "enforceShellOrShellOrRoot",
    "handleIncomingUser",
    "isSameProfileGroup",
    "isInSameProfileGroup",
    "checkCrossUserPermission"
  ])
}

/**
 * Family 5b — package-ownership verification (caller's UID owns the
 * provided packageName). The classic two-call pattern is
 * `int uid = mPackageManager.getPackageUid(pkg, ...); if (uid != callingUid) throw ...`.
 */
predicate isPackageOwnershipCheckCall(MethodCall mc) {
  mc.getMethod().hasName([
    "getPackageUid",
    "getPackageUidAsUser",
    "checkPackage",
    "checkPackagesForUid",
    "filterAppAccess"
  ])
}

/**
 * @EnforcePermission emits, via the AIDL compiler, a call to
 * `permissionEnforcer.enforcePermission(...)` at method entry; older
 * AIDLs emit `super.<MethodName>_enforcePermission()` from a Stub
 * helper. Either is a real gate.
 */
predicate isEnforcePermissionAnnotationCall(MethodCall mc) {
  mc.getMethod().hasName("enforcePermission") and
  mc.getMethod().getDeclaringType().getName() = "PermissionEnforcer"
  or
  mc.getMethod().getName().matches("%_enforcePermission")
}

/**
 * Any caller-trust gate — union of all families. Used by Q5.
 */
predicate isPermissionOrUidGate(Expr e) {
  isPermissionCheckCall(e) or
  isOwnerAssertionCall(e) or
  isUidGateExpr(e) or
  isEnforcePermissionAnnotationCall(e)
}

/**
 * URI-permission-focused gate (Q3).
 */
predicate enforcesUriPermission(Expr e) {
  isUriPermissionGateCall(e)
}

/**
 * Cross-user / package-ownership gate (Q6).
 */
predicate enforcesCrossUser(Expr e) {
  isCrossUserGateCall(e)
}

predicate verifiesPackageOwnership(Expr e) {
  isPackageOwnershipCheckCall(e)
}

/**
 * "Caller is authenticated" — a gate that establishes WHO the caller is
 * (Q4). This is broader than isPermissionOrUidGate because it accepts ANY
 * identity check, not only a permission/UID match.
 */
predicate authenticatesCaller(Expr e) {
  isPermissionOrUidGate(e) or
  isOwnerAssertionCall(e) or
  isCrossUserGateCall(e) or
  isPackageOwnershipCheckCall(e) or
  isUriPermissionGateCall(e)
}

/**
 * Calls that *clear* calling identity. Q4 fires when one of these executes
 * before any authenticatesCaller call.
 */
predicate isClearCallingIdentityCall(MethodCall mc) {
  mc.getMethod().hasName(["clearCallingIdentity", "withCleanCallingIdentity"]) and
  mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "Binder")
}

/**
 * Holds if method `m` contains any trust gate. Used as a coarse method-
 * level filter where dataflow-precise gating is too expensive.
 */
predicate methodContainsGate(Method m) {
  exists(Expr e |
    e.getEnclosingCallable() = m and
    (isPermissionOrUidGate(e) or
     isUriPermissionGateCall(e) or
     isCrossUserGateCall(e) or
     isPackageOwnershipCheckCall(e))
  )
}

// ---------------------------------------------------------------------------
// StateMutationGates — PR4.5 gate idioms transcribed from the 5 verified
// calibration patches. SM1 uses these to recognize an authority gate
// anywhere on the call-graph path from a Stub/CP method to the state-
// mutation sink.
//
// The set is wider than file_uri's TrustGates because state-mutation
// fixes vary more: standard perm-check, provider 3-arg form,
// Context.checkPermission(p, pid, uid) ==/!= PERMISSION_GRANTED comparison,
// @EnforcePermission-emitted helpers, named caller-package verifier,
// UriGrantsManager URI-perm check, isolated/sandbox process rejection.
// ---------------------------------------------------------------------------

/**
 * Provider 3-arg form: `enforceCallingPermission(Uri uri, Bundle extras,
 * boolean readOnly)`. CVE-2024-43089's MediaProvider fix idiom.
 */
predicate isProviderEnforceCallingPermission3Arg(MethodCall mc) {
  mc.getMethod().hasName("enforceCallingPermission") and
  mc.getNumArgument() = 3 and
  exists(Parameter p0 | p0 = mc.getMethod().getParameter(0) |
    p0.getType().(RefType).hasName("Uri")
  )
}

/**
 * Context.checkPermission(perm, pid, uid) compared against
 * PackageManager.PERMISSION_GRANTED. CVE-2024-34738's fix uses this
 * pattern in AppOpsService. We accept the bare call as a gate; the
 * == comparison happens downstream and we don't try to verify it.
 */
predicate isContextCheckPermission3Arg(MethodCall mc) {
  mc.getMethod().hasName("checkPermission") and
  mc.getMethod().getNumberOfParameters() = 3 and
  (
    mc.getMethod().getDeclaringType().hasName("Context") or
    mc.getMethod().getDeclaringType().getASupertype*().hasName("Context")
  )
}

/**
 * `@EnforcePermission` annotation expands to a `super.X_enforcePermission()`
 * call in the AIDL-emitted Stub dispatch.
 */
predicate isEnforcePermissionAnnotationHelper(MethodCall mc) {
  mc.getMethod().getName().matches("%_enforcePermission")
  or
  mc.getMethod().hasName("enforcePermission") and
  mc.getMethod().getDeclaringType().getName() = "PermissionEnforcer"
}

/**
 * UriGrantsManagerInternal.checkGrantUriPermission and look-alike
 * wrappers. CVE-2024-31319's fix wraps it in
 * `verifyPrivilegedListenerUriPermission` — we match on the
 * underlying call rather than the wrapper name.
 */
predicate isCheckGrantUriPermission(MethodCall mc) {
  mc.getMethod().hasName("checkGrantUriPermission") and
  mc.getMethod().getDeclaringType().getName().matches("%UriGrantsManager%")
}

/**
 * Named caller-package verification helper. CVE-2023-40105's
 * `enforceCallingPackage(packageName, callingUid)` is the canonical
 * shape; the body compares getPackageUid against callingUid.
 */
predicate isEnforceCallingPackageHelper(MethodCall mc) {
  mc.getMethod().hasName("enforceCallingPackage") and
  mc.getMethod().getNumberOfParameters() = 2
}

/**
 * Isolated/sandbox process exclusions. CVE-2023-21117's fix calls
 * `enforceNotIsolatedCaller` and `Process.isSdkSandboxUid` (the
 * latter as a guard: throws if true).
 */
predicate isIsolatedCallerGate(MethodCall mc) {
  mc.getMethod().hasName("enforceNotIsolatedCaller")
  or
  mc.getMethod().hasName("isSdkSandboxUid") and
  mc.getMethod().getDeclaringType().getName() = "Process"
  or
  mc.getMethod().hasName("isIsolatedUid") and
  mc.getMethod().getDeclaringType().getName() = "UserHandle"
}

/**
 * The state_mutation gate union — SM1's "any gate on the path"
 * disjunction. Includes file_uri's Permission/UID/EnforcePermission
 * gates plus the state-mutation-specific idioms above.
 *
 * Module name doesn't exist in QL semantically; everything lives in
 * the top-level lib.TrustGates namespace. The file_uri queries don't
 * import this predicate so no cross-pollination.
 */
predicate isStateMutationGate(Expr e) {
  e instanceof MethodCall and
  (
    isProviderEnforceCallingPermission3Arg(e) or
    isContextCheckPermission3Arg(e) or
    isEnforcePermissionAnnotationHelper(e) or
    isCheckGrantUriPermission(e) or
    isEnforceCallingPackageHelper(e) or
    isIsolatedCallerGate(e) or
    isPermissionCheckCall(e)            // 1-arg perm checks
  )
  or
  // UID equality (Binder.getCallingUid() == Process.SYSTEM_UID etc.)
  isUidGateExpr(e)
  or
  // @EnforcePermission via instance helper
  e instanceof MethodCall and
  isEnforcePermissionAnnotationCall(e)
}

/**
 * Holds if `m` has at least one state-mutation gate call in its body.
 * Used by SM1 to gate call-graph reachability.
 */
predicate methodContainsStateMutationGate(Method m) {
  exists(Expr e |
    e.getEnclosingCallable() = m and isStateMutationGate(e)
  )
}
