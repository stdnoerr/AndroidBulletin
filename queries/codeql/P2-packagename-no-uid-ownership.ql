/**
 * @name Caller-supplied package name reaches privileged op without UID-ownership check
 * @description Structural variant: a `String packageName`-style parameter on a
 *              binder Stub method is passed to a privileged PackageManager /
 *              ActivityManager / AppOps sink in the same method body, with no
 *              UID-ownership check (`verifyPackageOwnership`, `getPackageUid` +
 *              UID equality, `enforceCallingPackage`, `checkPackage`,
 *              `noteOp`/`startOp` on the same package) anywhere in the body.
 *              Lighter than TaintTracking — broad-source taint variant didn't
 *              terminate on this DB shape.
 * @kind problem
 * @id absp/packagename-no-uid-ownership
 * @problem.severity warning
 * @security-severity 7.5
 * @tags security
 *       plan-id/P2
 *       source/corpus
 *       source-bucket/Framework-PackageManager
 *       broadened-from-exemplar/AMS-package-name-spoof
 */

import java

/** A method on an AIDL Stub that takes a String parameter named like 'package' or 'pkg'. */
class StubMethodWithPackageParam extends Method {
  Parameter pkgParam;

  StubMethodWithPackageParam() {
    this.fromSource() and
    this.isPublic() and
    not this.isStatic() and
    this.getDeclaringType().getASupertype+().getName().matches("%Stub") and
    pkgParam = this.getAParameter() and
    pkgParam.getType().(RefType).hasQualifiedName("java.lang", "String") and
    pkgParam.getName().regexpMatch("(?i).*(package|pkg|callingpkg|callerpkg).*") and
    not this.getName() = "asInterface" and
    not this.getName() = "asBinder" and
    not this.getName() = "queryLocalInterface" and
    not this.getName().matches("on%Transact%") and
    exists(this.getBody().getAChild())
  }

  Parameter getPackageParam() { result = pkgParam }
}

/** A method call that passes our package param to a privileged package-using sink. */
predicate isPackagePrivilegedSink(MethodCall mc, Parameter p) {
  mc.getAnArgument() = p.getAnAccess() and
  (
    mc.getMethod().getDeclaringType().getASupertype*()
      .hasQualifiedName("android.content.pm", ["PackageManager", "IPackageManager"]) and
    mc.getMethod().getName().regexpMatch(
      "(get|check|set|delete|install|grant|revoke|update|clear|remove|enable|disable|hide|suspend|setComponentEnabled).*"
    )
    or
    mc.getMethod().getDeclaringType().getASupertype*()
      .hasQualifiedName("android.app", ["ActivityManager", "IActivityManager"]) and
    mc.getMethod().getName().regexpMatch(
      "(killApplication|killBackgroundProcesses|forceStopPackage|killUid|getPackageUid).*"
    )
    or
    mc.getMethod().hasName(["noteOp", "noteOpNoThrow", "startOp", "startOpNoThrow"])
    or
    mc.getMethod().hasName("setPackage") and
    mc.getMethod().getDeclaringType()
      .hasQualifiedName("android.content", "Intent")
  )
}

/** A method call that verifies the caller owns/can-access the package. */
predicate isPackageOwnershipCheck(MethodCall mc) {
  mc.getMethod().hasName([
    "verifyPackageOwnership", "ensureCallerIsOwner",
    "checkPackage", "verifyPackage",
    "enforceCallingPackage", "checkCallingPackage",
    "enforceCallerIsOwnerOrSystem"
  ])
  or
  // getPackageUid(pkg) appearing alongside a getCallingUid implies the
  // caller probably checked ownership — treat as a barrier signal.
  exists(MethodCall callingUid |
    mc.getMethod().hasName("getPackageUid") and
    mc.getEnclosingCallable() = callingUid.getEnclosingCallable() and
    callingUid.getMethod().hasName("getCallingUid")
  )
}

from StubMethodWithPackageParam m, MethodCall sink
where
  sink.getEnclosingCallable() = m and
  isPackagePrivilegedSink(sink, m.getPackageParam()) and
  not exists(MethodCall check |
    check.getEnclosingCallable() = m and isPackageOwnershipCheck(check)
  )
select sink,
  "Stub method " + m.getDeclaringType().getName() + "." + m.getName() +
  " passes caller-supplied " + m.getPackageParam().getName() +
  " to " + sink.getMethod().getName() +
  " with no package-ownership check anywhere in the body."
