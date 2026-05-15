/**
 * @name Q1: Path injection via new File(parent, child) from exposed parameter
 * @description The F1 family. A formal parameter of a method on an exposed
 *              class (Stub or ContentProvider subclass) flows into the child
 *              argument of a `new File(parent, child)` site cataloged in PR 3,
 *              without passing through a canonicalization, containment, or
 *              traversal-rejection sanitizer.
 * @kind problem
 * @id absp/path-injection-new-file
 * @problem.severity warning
 * @security-severity 7.5
 * @tags security
 *       external/cwe/cwe-022
 *       absp/query-id/Q1
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.DataFlow
import lib.Sinks
import lib.AttackSurface
import lib.PathSanitizers

private module Q1Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      // String, Uri, or CharSequence — the param types F1 cares about.
      (
        p.getType().(RefType).hasQualifiedName("java.lang", "String") or
        p.getType().(RefType).hasQualifiedName("java.lang", "CharSequence") or
        p.getType().(RefType).hasQualifiedName("android.net", "Uri")
      )
    )
  }

  predicate isSink(DataFlow::Node n) {
    // The catalog row's expression IS a `new File(parent, child)` call.
    // For dataflow we want the `child` argument node of that constructor.
    exists(ConstructorCall cc |
      cc.getConstructedType().hasQualifiedName("java.io", "File") and
      cc.getNumArgument() = 2 and
      isCatalogRowOfType(cc, "new_File") and
      n.asExpr() = cc.getArgument(1)
    )
  }

  predicate isBarrier(DataFlow::Node n) { isSanitized(n) }
}

module Q1Flow = TaintTracking::Global<Q1Config>;

from DataFlow::Node source, DataFlow::Node sink
where Q1Flow::flow(source, sink)
select sink,
  "Q1: caller-supplied $@ flows into new File(parent, child) at a catalog sink " +
  "(no canonicalization/containment/rejection on path).",
  source, source.toString()
