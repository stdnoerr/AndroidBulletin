/**
 * @name Activity-launch path missing background-activity-launch (BAL) guard
 * @description A WindowManager / ActivityTaskManager method invokes
 *              `startActivity*` (or wraps an Intent into a launch) without a
 *              visible BAL guard — `mRestrictedBgActivity`,
 *              `BackgroundActivityStartController.checkBackgroundActivityStart`,
 *              or `mAtmInternal.checkBackgroundActivityStart`. Recurring WM
 *              corpus pattern (CVE-2023-21269 added missing BAL check on
 *              `isLaunchIntoPip()` branch in `startActivityInner`).
 * @kind problem
 * @id absp/bal-guard-missing
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       plan-id/P12
 *       source/corpus
 *       source-bucket/Framework-WindowManager
 *       broadened-from-exemplar/CVE-2023-21269
 */

import java

predicate isLaunchOp(MethodCall mc) {
  mc.getMethod().hasName([
    "startActivityInner", "startActivityFromRecents",
    "moveTaskToFront",
    "executeRequest",   // ActivityStarter
    "addStartingWindow",
    "updatePictureInPictureMode", "enterPictureInPictureMode",
    "moveTopActivityToPinnedRootTask"
  ])
  and mc.getMethod().getDeclaringType().getQualifiedName().matches("com.android.server.%")
}

predicate hasBalGuard(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().hasName([
      "checkBackgroundActivityStart",
      "shouldAbortBackgroundActivityStart",
      "shouldNotBlockBackgroundActivityStart"
    ])
  )
  or
  exists(FieldAccess fa | fa.getEnclosingCallable() = m |
    fa.getField().getName().regexpMatch("(?i).*(restrictedBgActivity|bgActivityCheck|allowBackground).*")
  )
}

from MethodCall priv, Method enclosing
where
  isLaunchOp(priv) and
  enclosing = priv.getEnclosingCallable() and
  enclosing.fromSource() and
  enclosing.getDeclaringType().getQualifiedName().matches("com.android.server.wm.%") and
  not hasBalGuard(enclosing) and
  not enclosing.isPrivate() and
  // Skip self-invocation (the launch op IS the enclosing method)
  not enclosing.getName() = priv.getMethod().getName()
select priv,
  "Launch op " + priv.getMethod().getName() + " in " +
  enclosing.getDeclaringType().getName() + "." + enclosing.getName() +
  " has no visible BAL guard in body."
