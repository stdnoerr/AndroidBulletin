/**
 * @name Stub binder method invokes privileged sink under cleared calling identity
 * @description Structural variant: a Stub binder method calls
 *              `Binder.clearCallingIdentity()` and within the same body invokes
 *              a privileged sink (broadcast, intent dispatch, settings put,
 *              package mutator) where the sink takes one of the binder
 *              method's reference parameters. Approximates the
 *              caller-data-under-elevated-identity pattern without
 *              TaintTracking (broad-source taint variant did not terminate).
 * @kind problem
 * @id absp/cleared-identity-taint
 * @problem.severity warning
 * @security-severity 7.5
 * @tags security
 *       plan-id/E1
 *       source/external
 *       broadened-from-exemplar/Oversecured-binder-identity
 */

import java

class ClearIdentityCall extends MethodCall {
  ClearIdentityCall() {
    this.getMethod().hasName("clearCallingIdentity") and
    this.getMethod().getDeclaringType().hasQualifiedName("android.os", "Binder")
  }
}

class StubMethod extends Method {
  StubMethod() {
    this.fromSource() and
    this.isPublic() and
    not this.isStatic() and
    this.getDeclaringType().getASupertype+().getName().matches("%Stub") and
    not this.getName() = "asInterface" and
    not this.getName() = "asBinder" and
    not this.getName() = "queryLocalInterface" and
    not this.getName().matches("on%Transact%") and
    exists(this.getBody().getAChild())
  }
}

predicate isPrivilegedSinkCall(MethodCall mc) {
  mc.getMethod().hasName([
    "sendBroadcast", "sendBroadcastAsUser", "sendOrderedBroadcast",
    "sendOrderedBroadcastAsUser", "sendStickyBroadcast",
    "startActivity", "startActivityAsUser", "startActivities",
    "startService", "startServiceAsUser", "bindService", "bindServiceAsUser"
  ])
  or
  exists(RefType t | t = mc.getMethod().getDeclaringType().getASupertype*() |
    t.hasQualifiedName("android.provider",
      ["Settings$Secure", "Settings$Global", "Settings$System"])
  ) and
  mc.getMethod().getName().matches("put%")
  or
  mc.getMethod().getDeclaringType().getASupertype*()
    .hasQualifiedName("android.content.pm", ["PackageManager", "IPackageManager"]) and
  mc.getMethod().getName().regexpMatch(
    "(set|delete|install|grant|revoke|update|clear|remove|enable|disable|hide|suspend).*"
  )
}

from StubMethod m, ClearIdentityCall clear, MethodCall sink, Parameter p, Expr arg
where
  clear.getEnclosingCallable() = m and
  sink.getEnclosingCallable() = m and
  isPrivilegedSinkCall(sink) and
  // sink takes one of the method's reference parameters (caller-supplied data
  // flowing into the privileged operation)
  p = m.getAParameter() and
  p.getType() instanceof RefType and
  arg = sink.getAnArgument() and
  arg = p.getAnAccess() and
  // Sequential ordering: clear precedes sink within the source
  clear.getLocation().getStartLine() < sink.getLocation().getStartLine()
select sink,
  "Stub " + m.getDeclaringType().getName() + "." + m.getName() +
  " invokes " + sink.getMethod().getName() +
  " with caller-supplied parameter '" + p.getName() +
  "' under cleared identity."
