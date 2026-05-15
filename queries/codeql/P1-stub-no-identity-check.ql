/**
 * @name Binder Stub method performs privileged op without any caller-identity check
 * @description A method declared on a class extending `*.Stub` (i.e., reachable
 *              over Binder IPC) performs a privileged operation (broadcast,
 *              system Settings write, package-manager mutator, ActivityManager
 *              mutator, etc.) but its body contains no call to `enforce*`,
 *              `checkPermission*`, `getCallingUid`, or any other caller-identity
 *              gate. Approximation: misses cases where the check is delegated
 *              to a helper. False positives expected; LLM filter dispatches.
 * @kind problem
 * @id absp/stub-no-identity-check
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       plan-id/P1
 *       source/corpus
 *       source-bucket/Framework-ActivityManager
 *       broadened-from-exemplar/AMS-openContentUri
 */

import java

/** A method directly declared on a class transitively extending an AIDL Stub. */
class StubMethod extends Method {
  StubMethod() {
    this.getDeclaringType().getASupertype+().getName().matches("%Stub") and
    this.fromSource() and
    this.isPublic() and
    not this.isStatic() and
    not this.getName().matches("on%Transact%") and
    not this.getName() = "asInterface" and
    not this.getName() = "asBinder" and
    not this.getName() = "queryLocalInterface" and
    not this.getName() = "getInterfaceDescriptor" and
    // Skip generated stubs themselves; we want subclass overrides
    not this.getDeclaringType().getName().matches("Stub") and
    // Method must have a non-trivial body
    exists(this.getBody().getAChild())
  }
}

/** A method call that performs an identity / permission / ownership check. */
predicate isIdentityCheck(MethodCall mc) {
  mc.getMethod().hasName([
    // Context permission enforcers
    "enforceCallingPermission", "enforceCallingOrSelfPermission",
    "enforcePermission", "checkCallingPermission",
    "checkCallingOrSelfPermission", "checkPermission",
    "enforceCallingUriPermission", "checkCallingUriPermission",
    // Identity getters (presence implies the method is using calling identity)
    "getCallingUid", "getCallingPid", "getCallingUserHandle",
    "getCallingUserId",
    // Common framework wrappers
    "enforceCallingPackage", "checkCallingPackage",
    "enforceNotIsolatedCaller", "verifyPackageOwnership",
    "verifyPackage", "ensureCallerIsOwner",
    "enforceShell", "enforceShellOrRoot", "enforceCrossUserPermission",
    "isCallerInstantApp", "isCallerSameApp",
    // PackageManager-level ownership
    "getPackageUid", "getPackageUidAsUser",
    // Dump-only short-circuits
    "checkDumpPermission", "dumpCheckCaller"
  ])
  or
  // Anything starting with "enforce" / "checkCaller" / "verify" likely intends gating
  mc.getMethod().getName().regexpMatch("(enforce|checkCaller|verifyCaller|requireCaller).*")
}

/**
 * A method call that mutates privileged state — the kind of operation that
 * requires the caller to be authorised.
 */
predicate isPrivilegedOp(MethodCall mc) {
  // Broadcast / intent fire
  mc.getMethod().hasName([
    "sendBroadcast", "sendBroadcastAsUser", "sendOrderedBroadcast",
    "sendStickyBroadcast", "sendStickyBroadcastAsUser",
    "startActivity", "startActivityAsUser", "startActivityAsCaller",
    "startActivities", "startActivitiesAsUser",
    "startService", "startServiceAsUser", "bindService", "bindServiceAsUser"
  ])
  or
  // Settings writes
  exists(RefType t | t = mc.getMethod().getDeclaringType().getASupertype*() |
    t.hasQualifiedName("android.provider", ["Settings$Secure", "Settings$Global", "Settings$System"])
  ) and
  mc.getMethod().getName().matches("put%")
  or
  // PackageManager / IPackageManager mutators
  mc.getMethod().getDeclaringType().getASupertype*()
    .hasQualifiedName("android.content.pm", ["PackageManager", "IPackageManager",
                                              "IPackageManagerNative"]) and
  mc.getMethod().getName().regexpMatch(
    "(set|delete|install|grant|revoke|update|clear|remove|add|enable|disable|hide|suspend).*"
  )
  or
  // ActivityManager / IActivityManager mutators
  mc.getMethod().getDeclaringType().getASupertype*()
    .hasQualifiedName("android.app", ["ActivityManager", "IActivityManager"]) and
  mc.getMethod().getName().regexpMatch(
    "(kill|forceStop|set|remove|update|broadcastIntent|killUid|killApplication).*"
  )
  or
  // Process.killUid and the like
  mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "Process") and
  mc.getMethod().getName().matches("kill%")
}

from StubMethod m, MethodCall priv
where
  priv.getEnclosingCallable() = m and
  isPrivilegedOp(priv) and
  not exists(MethodCall check |
    check.getEnclosingCallable() = m and isIdentityCheck(check)
  )
select priv,
  "Stub method " + m.getDeclaringType().getName() + "." + m.getName() +
  " calls privileged op " + priv.getMethod().getName() +
  " with no caller-identity / permission check anywhere in its body."
