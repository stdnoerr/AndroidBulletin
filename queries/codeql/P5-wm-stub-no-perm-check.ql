/**
 * @name WindowManager Stub method invokes privileged WM op without permission/identity check
 * @description A method on a WM-related Stub class (WindowManagerService,
 *              ActivityTaskManagerService, etc.) performs an operation that
 *              changes window state, focus, dump output, or activity launch
 *              parameters, but its body contains no `enforce*`, `checkPermission*`,
 *              `checkDumpPermission`, `getCallingUid` or other identity gate.
 *              R2-corpus pattern. Examples in corpus: CVE-2025-26422 (dump()
 *              dispatched before checkDumpPermission); CVE-2025-0097
 *              (EmbeddedWindowController missing UID equality).
 * @kind problem
 * @id absp/wm-stub-no-perm-check
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       plan-id/P5
 *       source/corpus
 *       source-bucket/Framework-WindowManager
 *       broadened-from-exemplar/CVE-2025-26422
 */

import java

class WmStubMethod extends Method {
  WmStubMethod() {
    this.fromSource() and
    this.isPublic() and
    not this.isStatic() and
    this.getDeclaringType().getASupertype+().getName().matches("%Stub") and
    this.getDeclaringType().getQualifiedName().matches("com.android.server.wm.%") and
    not this.getName() = "asInterface" and
    not this.getName() = "asBinder" and
    not this.getName() = "queryLocalInterface" and
    not this.getName().matches("on%Transact%") and
    exists(this.getBody().getAChild())
  }
}

predicate isWmIdentityCheck(MethodCall mc) {
  mc.getMethod().hasName([
    "enforceCallingPermission", "enforceCallingOrSelfPermission",
    "enforcePermission", "checkCallingPermission",
    "checkCallingOrSelfPermission", "checkPermission",
    "getCallingUid", "getCallingPid", "getCallingUserId",
    "checkDumpPermission",
    "checkBootCompletedReceiverPermission",
    "enforceCallingUriPermission", "checkCallingUriPermission",
    "enforceNotIsolatedCaller",
    "enforceCanCallShortcutHostPermission",
    "verifyCanLaunchOf"
  ])
  or
  mc.getMethod().getName().regexpMatch("(enforce|checkCaller|verifyCaller|requireCaller).*")
}

predicate isWmPrivilegedOp(MethodCall mc) {
  mc.getMethod().hasName([
    // Activity lifecycle / launch
    "startActivity", "startActivityAsUser", "startActivityAsCaller",
    "startActivities", "moveTaskToFront",
    "removeTask", "removeAllVisibleRecentTasks",
    "setLockScreenShown", "setLockTaskMode", "stopLockTaskMode",
    "setFocusedTask", "setFocusedRootTask",
    // Window state mutation
    "setForceHideNonSystemOverlayWindowIfNeeded",
    "addWindow", "removeWindow", "setWindowToken",
    "setKeyguardLocked", "dismissKeyguard",
    // PiP / fullscreen
    "updatePictureInPictureMode", "enterPictureInPictureMode",
    // dumps that may leak state
    "dumpAllAccountsLocked"
  ])
}

from WmStubMethod m, MethodCall priv
where
  priv.getEnclosingCallable() = m and
  isWmPrivilegedOp(priv) and
  not exists(MethodCall check |
    check.getEnclosingCallable() = m and isWmIdentityCheck(check)
  )
select priv,
  "WM Stub " + m.getDeclaringType().getName() + "." + m.getName() +
  " calls " + priv.getMethod().getName() +
  " without identity/permission check in body."
