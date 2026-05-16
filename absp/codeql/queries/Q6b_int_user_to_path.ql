/**
 * @name Q6b: Caller-controlled int userId flows into a path-construction sink without cross-user gate
 * @description int parameter named `userId` / `userHandle` / `profileId`
 *              on an exposed method flows into a catalog sink RESTRICTED
 *              to `new_File` / `path_resolve` / `paths_get` /
 *              `parcel_fd_open` (path-construction shapes). Dropped
 *              `binder_stub_reaches_sink` and `content_provider_open_file`
 *              from the sink set: userId rarely flows directly into those
 *              without going through a String intermediate (covered by Q6a).
 *
 *              Split from the original Q6 (perf detail): the int +
 *              String combined source set produced pathological join
 *              plans on smaller DBs.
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
 * Holds if `p` is a userId-style integer parameter.
 */
predicate isUserIdParameter(Parameter p) {
  p.getType().hasName("int") and
  p.getName().regexpMatch("(?i).*(userid|user|profileid|profile|userhandle)$")
}

/**
 * Path-construction sink categories Q6b accepts. Drops the binder-stub
 * summary and CP-open rows since int userId flows reach those via
 * String intermediates (Q6a territory).
 */
private predicate isQ6bSinkType(string t) {
  t = "new_File" or t = "path_resolve" or t = "paths_get" or t = "parcel_fd_open"
}

private module Q6BConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      isUserIdParameter(p)
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(Expr e, string t |
      isCatalogRowOfType(e, t) and
      isQ6bSinkType(t) and
      n.asExpr() = e
    )
    or
    exists(MethodCall mc, string t |
      isCatalogRowOfType(mc, t) and
      isQ6bSinkType(t) and
      n.asExpr() = mc.getAnArgument()
    )
    or
    exists(ConstructorCall cc, string t |
      isCatalogRowOfType(cc, t) and
      isQ6bSinkType(t) and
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

module Q6BFlow = TaintTracking::Global<Q6BConfig>;

from DataFlow::Node source, DataFlow::Node sink
where Q6BFlow::flow(source, sink)
select sink,
  "Q6 (b): caller-controlled int $@ (userId-shaped) flows into a path-construction " +
  "sink without cross-user gate.",
  source, source.toString()
