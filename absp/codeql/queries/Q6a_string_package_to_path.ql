/**
 * @name Q6a: Caller-controlled String packageName flows into a path without cross-user gate
 * @description String parameter named `packageName` / `callingPackage` /
 *              `pkg` / `pkgName` on an exposed method flows into a
 *              catalog sink without an `enforceCrossUserPermission` /
 *              `enforceShellPermissions` / `verifiesPackageOwnership`
 *              gate.
 *
 *              Split from the original Q6 (perf detail): the int +
 *              String combined source set produced pathological join
 *              plans on smaller DBs. Both Q6a and Q6b emit candidates
 *              under query_id='Q6'; the split is invisible to
 *              downstream consumers.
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
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.DataFlow
import lib.Sinks
import lib.AttackSurface
import lib.TrustGates

/**
 * Holds if `p` is a packageName-style String parameter.
 */
predicate isPackageNameParameter(Parameter p) {
  p.getType().(RefType).hasQualifiedName("java.lang", "String") and
  p.getName().regexpMatch("(?i).*(packagename|callingpackage|pkg|pkgname)$")
}

private module Q6AConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      isPackageNameParameter(p)
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(Expr e |
      isAnyCatalogSink(e) and
      n.asExpr() = e
    )
    or
    exists(MethodCall mc |
      isAnyCatalogSink(mc) and
      n.asExpr() = mc.getAnArgument()
    )
    or
    exists(ConstructorCall cc |
      isAnyCatalogSink(cc) and
      n.asExpr() = cc.getAnArgument()
    )
  }

  predicate isBarrier(DataFlow::Node n) {
    exists(Method m, MethodCall gate |
      m = n.getEnclosingCallable() and
      gate.getEnclosingCallable() = m and
      (enforcesCrossUser(gate) or verifiesPackageOwnership(gate))
    )
  }
}

module Q6AFlow = TaintTracking::Global<Q6AConfig>;

from DataFlow::Node source, DataFlow::Node sink
where Q6AFlow::flow(source, sink)
select sink,
  "Q6 (a): caller-controlled String $@ (packageName-shaped) flows into a " +
  "catalog sink without cross-user / package-ownership gate.",
  source, source.toString()
