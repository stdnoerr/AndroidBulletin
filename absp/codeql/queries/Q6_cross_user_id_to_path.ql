/**
 * @name Q6: Caller-controlled userId/packageName flows into a path without cross-user gate
 * @description A method takes an int userId/profileId or String packageName
 *              parameter (matched by name regex), and that parameter flows
 *              into a catalog sink without an enforceCrossUserPermission or
 *              package-ownership verification on the same method.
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
 * Holds if `p` is a packageName-style String parameter.
 */
predicate isPackageNameParameter(Parameter p) {
  p.getType().(RefType).hasQualifiedName("java.lang", "String") and
  p.getName().regexpMatch("(?i).*(packagename|callingpackage|pkg|pkgname)$")
}

private module Q6Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      (isUserIdParameter(p) or isPackageNameParameter(p))
    )
  }

  predicate isSink(DataFlow::Node n) {
    exists(Expr e |
      isAnyCatalogSink(e) and
      n.asExpr() = e
    )
    or
    // Also accept argument-position sinks (the catalog row is the call
    // itself; arguments are common flow endpoints).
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

module Q6Flow = TaintTracking::Global<Q6Config>;

from DataFlow::Node source, DataFlow::Node sink
where Q6Flow::flow(source, sink)
select sink,
  "Q6: caller-controlled $@ flows into a catalog sink without cross-user " +
  "or package-ownership gate.",
  source, source.toString()
