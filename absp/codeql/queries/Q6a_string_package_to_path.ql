/**
 * @name Q6a: Stub method with String packageName parameter reaches path sink via cross-user-ungated chain
 * @description A Stub-extending method takes a `packageName` /
 *              `callingPackage` / `pkg` / `pkgName` String parameter,
 *              and can reach a path-construction sink (or any catalog
 *              sink) through a call chain on which no method has a
 *              cross-user / package-ownership gate.
 *
 *              Cross-method analysis via AttackSurface's
 *              `sinkReachableFromStubUngated(_, "cross_user")`. The
 *              packageName parameter doesn't have to FLOW into the sink
 *              (no TaintTracking) — the existence of an ungated path
 *              from a Stub-method-with-packageName-param to the sink
 *              is enough.
 *
 *              Both Q6a + Q6b register as query_id='Q6' downstream.
 *              The split is a perf detail (int + String combined
 *              source set produces pathological join plans on smaller
 *              DBs).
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

predicate isPackageNameParameter(Parameter p) {
  p.getType().(RefType).hasQualifiedName("java.lang", "String") and
  p.getName().regexpMatch("(?i).*(packagename|callingpackage|pkg|pkgname)$")
}

/**
 * Holds if `stubMethod` has a packageName-shaped String parameter AND
 * is on an exposed Stub class.
 */
predicate isQ6aStubMethod(Method stubMethod) {
  isMethodOnExposedClass(stubMethod) and
  extendsAidlStub(stubMethod.getDeclaringType()) and
  exists(Parameter p |
    p = stubMethod.getAParameter() and isPackageNameParameter(p)
  )
}

from Method sinkMethod, Expr sink, string f, int ln, string sinkType
where
  // Some Q6a-shaped Stub method reaches sinkMethod via an ungated
  // (cross_user-kind) call chain.
  exists(Method stub |
    isQ6aStubMethod(stub) and
    reachableUngatedByKind(stub, sinkMethod, "cross_user")
  ) and
  // Sink: any catalog row in sinkMethod's body.
  catalogSink(f, ln, sinkType, _, _, _) and
  sinkType != "binder_stub_reaches_sink" and
  sink.getFile().getRelativePath() = f and
  sink.getLocation().getStartLine() = ln and
  sink.getEnclosingCallable() = sinkMethod
select sink,
  "Q6 (a): Stub method with packageName parameter can reach sink (" +
  sinkType + ") in " + sinkMethod.getName() + " on " +
  sinkMethod.getDeclaringType().getName() +
  " through a call chain with no cross-user / package-ownership gate."
