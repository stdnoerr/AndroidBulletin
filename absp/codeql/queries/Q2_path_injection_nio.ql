/**
 * @name Q2: Path injection via NIO (Path.resolve / Paths.get) from exposed parameter
 * @description NIO equivalent of Q1. Same source set; sink is a catalog row
 *              of type `path_resolve` or `paths_get`. Distinct from Q1 because
 *              the dataflow shape differs — `resolve` is called on an existing
 *              Path, taint enters as the argument, not as the parent.
 * @kind problem
 * @id absp/path-injection-nio
 * @problem.severity warning
 * @security-severity 7.5
 * @tags security
 *       external/cwe/cwe-022
 *       absp/query-id/Q2
 *       speculative-until-calibrated
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.DataFlow
import lib.Sinks
import lib.AttackSurface
import lib.PathSanitizers

private module Q2Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      (
        p.getType().(RefType).hasQualifiedName("java.lang", "String") or
        p.getType().(RefType).hasQualifiedName("java.lang", "CharSequence") or
        p.getType().(RefType).hasQualifiedName("android.net", "Uri")
      )
    )
  }

  predicate isSink(DataFlow::Node n) {
    // Path.resolve($X) — taint enters as the single argument.
    exists(MethodCall mc |
      mc.getMethod().hasName("resolve") and
      mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path") and
      isCatalogRowOfType(mc, "path_resolve") and
      n.asExpr() = mc.getAnArgument()
    )
    or
    // Paths.get(first, more...) — any argument can carry traversal.
    exists(MethodCall mc |
      mc.getMethod().hasName("get") and
      mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Paths") and
      isCatalogRowOfType(mc, "paths_get") and
      n.asExpr() = mc.getAnArgument()
    )
  }

  predicate isBarrier(DataFlow::Node n) { isSanitized(n) }
}

module Q2Flow = TaintTracking::Global<Q2Config>;

from DataFlow::Node source, DataFlow::Node sink
where Q2Flow::flow(source, sink)
select sink,
  "Q2: caller-supplied $@ flows into NIO Path.resolve/Paths.get at a catalog sink " +
  "(no canonicalization/normalize+startsWith).",
  source, source.toString()
