/**
 * @name PendingIntent launch flags read from caller-supplied options without origin gate
 * @description Code reads PendingIntent launch flags (or similar
 *              caller-controlled flag bundle) from a `Bundle`/`BroadcastOptions`
 *              parameter and applies them to an outgoing Intent without first
 *              verifying the caller is a privileged origin (SystemUI, Recents,
 *              etc.). Recurring AM pattern: CVE corpus exemplar shows
 *              `PendingIntentRecord` applying `opts.getPendingIntentLaunchFlags()`
 *              to `finalIntent` for any caller — fix gates on
 *              `controller.mAtmInternal.isCallerRecents(Binder.getCallingUid())`.
 * @kind problem
 * @id absp/pi-launchflags-from-caller
 * @problem.severity warning
 * @security-severity 6.5
 * @tags security
 *       plan-id/P10
 *       source/corpus
 *       source-bucket/Framework-ActivityManager
 *       broadened-from-exemplar/PendingIntentRecord-launchflags
 */

import java

class FlagsFromOptionsCall extends MethodCall {
  FlagsFromOptionsCall() {
    this.getMethod().getName().regexpMatch(
      "get(PendingIntent)?LaunchFlags|getActivityFlags|getIntentFlags|getFlags"
    ) and
    this.getQualifier().getType() instanceof RefType and
    this.getQualifier().getType().(RefType).getName().regexpMatch(
      "(BroadcastOptions|ActivityOptions|Bundle|PendingIntent.*|StartActivityOptions)"
    )
  }
}

predicate hasCallerOriginGate(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().getName().regexpMatch(
      "(isCallerRecents|isCallerSystemUi|isCallerSystem|isSystem|enforceCallingOrSelfPermission|enforceCallingPermission|checkCallingPermission|checkCallingOrSelfPermission)"
    )
  )
}

from FlagsFromOptionsCall flags, Method enclosing, Expr sink
where
  enclosing = flags.getEnclosingCallable() and
  enclosing.fromSource() and
  enclosing.getDeclaringType().getQualifiedName().matches("com.android.server.%") and
  // The flag value must reach an Intent.setFlags() / .addFlags() / OR-assignment to .flags field
  exists(MethodCall mc | mc.getEnclosingCallable() = enclosing |
    sink = mc and
    mc.getMethod().hasName(["setFlags", "addFlags"]) and
    mc.getMethod().getDeclaringType().getQualifiedName() = "android.content.Intent"
  )
  and
  not hasCallerOriginGate(enclosing)
select flags,
  "Method " + enclosing.getDeclaringType().getName() + "." + enclosing.getName() +
  " reads launch flags from caller-supplied options and applies them to an Intent without a caller-origin gate."
