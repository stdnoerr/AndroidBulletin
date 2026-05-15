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
