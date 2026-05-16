/**
 * @name Q6b: Stub method with int userId parameter reaches path-construction sink via cross-user-ungated chain
 * @description A Stub-extending method takes a `userId` / `userHandle`
 *              / `profileId` int parameter, and can reach a path-
 *              construction sink (`new_File`, `path_resolve`,
 *              `paths_get`, `parcel_fd_open`) through a call chain on
 *              which no method has a cross-user / package-ownership
 *              gate.
 *
 *              Sink set is narrower than Q6a — drops
 *              `binder_stub_reaches_sink` and
 *              `content_provider_open_file` because int userId rarely
 *              flows into those without a String intermediate (Q6a
 *              territory).
 *
 * @kind problem
 * @id absp/cross-user-id-to-path
 * @problem.severity warning
 * @security-severity 8.5
 * @tags security
 *       external/cwe/cwe-863
 *       absp/query-id/Q6
 */

import java
import lib.AttackSurface
import lib.Sinks
import lib.TrustGates

predicate isUserIdParameter(Parameter p) {
  p.getType().hasName("int") and
  p.getName().regexpMatch("(?i).*(userid|user|profileid|profile|userhandle)$")
}

predicate isQ6bStubMethod(Method stubMethod) {
  isMethodOnExposedClass(stubMethod) and
  extendsAidlStub(stubMethod.getDeclaringType()) and
  exists(Parameter p |
    p = stubMethod.getAParameter() and isUserIdParameter(p)
  )
}

private predicate isQ6bSinkType(string t) {
  t = "new_File" or t = "path_resolve" or t = "paths_get" or t = "parcel_fd_open"
}

from Method sinkMethod, Expr sink, string f, int ln, string sinkType
where
  exists(Method stub |
    isQ6bStubMethod(stub) and
    reachableUngatedByKind(stub, sinkMethod, "cross_user")
  ) and
  catalogSink(f, ln, sinkType, _, _, _) and
  isQ6bSinkType(sinkType) and
  sink.getFile().getRelativePath() = f and
  sink.getLocation().getStartLine() = ln and
  sink.getEnclosingCallable() = sinkMethod
select sink,
  "Q6 (b): Stub method with int userId parameter can reach path-" +
  "construction sink (" + sinkType + ") in " + sinkMethod.getName() +
  " on " + sinkMethod.getDeclaringType().getName() +
  " through a call chain with no cross-user gate."
