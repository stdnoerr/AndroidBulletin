/**
 * @name Q1a: Path injection — direct sink from exposed-class parameter
 * @description Q1.a structural variant: parameter on a Stub or
 *              ContentProvider subclass method (String/Uri/CharSequence/
 *              int) flows into a catalog row of type `new_File` /
 *              `path_resolve` / `paths_get` without passing through a
 *              sanitizer.
 *
 *              Split from the original merged Q1 for memory reasons.
 *              Both Q1a + Q1b register as query_id='Q1' downstream.
 *
 *              NB: ran as @kind path-problem in an earlier iteration —
 *              PathGraph emission against the full-AOSP-tree validation
 *              DB still took >40 min per side even with the variant
 *              split. Reverted to @kind problem; per-path acceptance
 *              for Q1 is deferred to PR6 (litmus matrix is built
 *              anyway and we'll have the budget for PathGraph there).
 *              Q1's calibration is currently --include-speculative.
 *
 * @kind problem
 * @id absp/path-injection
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

predicate isPathSinkArg(DataFlow::Node n) {
  exists(ConstructorCall cc |
    cc.getConstructedType().hasQualifiedName("java.io", "File") and
    cc.getNumArgument() = 2 and
    isCatalogRowOfType(cc, "new_File") and
    n.asExpr() = cc.getArgument(1)
  )
  or
  exists(MethodCall mc |
    mc.getMethod().hasName("resolve") and
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path") and
    isCatalogRowOfType(mc, "path_resolve") and
    n.asExpr() = mc.getAnArgument()
  )
  or
  exists(MethodCall mc |
    mc.getMethod().hasName("get") and
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Paths") and
    isCatalogRowOfType(mc, "paths_get") and
    n.asExpr() = mc.getAnArgument()
  )
}

private module Q1AConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      (
        p.getType().(RefType).hasQualifiedName("java.lang", "String") or
        p.getType().(RefType).hasQualifiedName("java.lang", "CharSequence") or
        p.getType().(RefType).hasQualifiedName("android.net", "Uri") or
        p.getType().hasName("int")
      )
    )
  }

  predicate isSink(DataFlow::Node n) { isPathSinkArg(n) }

  predicate isBarrier(DataFlow::Node n) { isSanitized(n) }
}

module Q1AFlow = TaintTracking::Global<Q1AConfig>;

from DataFlow::Node source, DataFlow::Node sink
where Q1AFlow::flow(source, sink)
select sink,
  "Q1 (a): caller-supplied $@ flows into a path-construction sink " +
  "(direct, no helper hop) without sanitizer.",
  source, source.toString()
