/**
 * @name Package install/grant operation without user-restriction policy check
 * @description A method invokes a package install / permission grant /
 *              install-flag mutation but the body contains no
 *              `UserManager.hasUserRestriction()` check (e.g., for
 *              `DISALLOW_INSTALL_APPS`, `DISALLOW_DEBUGGING_FEATURES`,
 *              `DISALLOW_INSTALL_UNKNOWN_SOURCES`). Recurring corpus
 *              pattern (CVE-2023-21257 added DISALLOW_INSTALL_APPS +
 *              DISALLOW_DEBUGGING_FEATURES checks before
 *              `ps.setInstalled(true)` inside `INSTALL_ALL_USERS` loop).
 * @kind problem
 * @id absp/install-grant-no-user-restriction
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       plan-id/P8
 *       source/corpus
 *       source-bucket/Framework-PackageManager
 *       broadened-from-exemplar/CVE-2023-21257
 */

import java

predicate isInstallOrGrantCall(MethodCall mc) {
  mc.getMethod().hasName([
    // Install path
    "setInstalled", "installPackage", "installPackageAsUser",
    "installNewPackage", "installNewPackageLI",
    "addPackageHelper", "commitPackagesLocked",
    // Permission grant
    "grantRuntimePermission", "grantRuntimePermissionsForSystemPackage",
    "grantRequestedRuntimePermissionsForUser",
    "grantSystemFixedPermission",
    // Install-flag mutation
    "setInstallReason", "setInstallSource",
    // Component enabled state
    "setComponentEnabledSetting", "setApplicationEnabledSetting",
    // Restricted profile / user-related installer ops
    "addUserRestriction", "setUserRestriction",
    "createUserUnchecked", "removeUserUnchecked"
  ])
}

predicate hasUserRestrictionCheck(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().hasName([
      "hasUserRestriction", "hasUserRestrictionForUser",
      "hasBaseUserRestriction", "getUserRestrictions",
      "isUserRestricted",
      "checkAdminCanSetUserRestriction"
    ])
  )
}

predicate hasOtherPolicyCheck(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().getName().regexpMatch(
      "(enforceUserRestriction|checkUserRestriction|enforceRestricted|isRestricted).*"
    )
  )
}

from MethodCall priv, Method enclosing
where
  isInstallOrGrantCall(priv) and
  enclosing = priv.getEnclosingCallable() and
  enclosing.fromSource() and
  enclosing.getDeclaringType().getQualifiedName().matches("com.android.server.pm.%") and
  not hasUserRestrictionCheck(enclosing) and
  not hasOtherPolicyCheck(enclosing) and
  // Skip non-public/private helpers that are far from binder-reachable
  not enclosing.isPrivate() and
  // Skip the obvious Setting/Pref helpers
  not enclosing.getName().regexpMatch("^(get|to|format|parse|build|create).*")
select priv,
  "Install/grant op " + priv.getMethod().getName() + " in " +
  enclosing.getDeclaringType().getName() + "." + enclosing.getName() +
  " has no UserManager.hasUserRestriction() / DISALLOW_* check."
