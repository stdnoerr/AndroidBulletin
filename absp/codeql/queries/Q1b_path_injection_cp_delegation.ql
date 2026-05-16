/**
 * @name Q1b: Path injection — ContentProvider override delegating into same-package helper
 * @description Q1.b structural variant: Uri parameter of an `openFile`
 *              / `openAssetFile` / `openTypedAssetFile` override flows
 *              through multi-hop same-package calls into a path-
 *              construction sink (`new_File` / `path_resolve` /
 *              `paths_get`). Suppressed by either a sanitizer or a
 *              UriPermission gate on the enclosing method.
 *
 *              Split from the merged Q1. Both Q1a + Q1b register as
 *              query_id='Q1' downstream.
 *
 *              See Q1a for the PathGraph deferral note: per-path
 *              acceptance is reserved for PR6.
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
import lib.TrustGates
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

predicate isCpOpenOverrideWithCatalogRow(Method m) {
  isContentProviderOpenOverride(m) and
  exists(string f, int ln |
    catalogSink(f, ln, "content_provider_open_file", _, _, _) and
    m.getFile().getRelativePath() = f and
    m.getLocation().getStartLine() - 5 <= ln and
    ln <= m.getBody().getLocation().getEndLine()
  )
}

predicate isSamePackageHelperCall(Method source, Method target, MethodCall call) {
  source = call.getEnclosingCallable() and
  target = call.getMethod() and
  target.getDeclaringType().getPackage() = source.getDeclaringType().getPackage() and
  target.fromSource() and
  exists(target.getBody())
}

private module Q1BConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Method m, Parameter p |
      isCpOpenOverrideWithCatalogRow(m) and
      p = m.getAParameter() and
      p.getType().(RefType).hasQualifiedName("android.net", "Uri") and
      n.asParameter() = p
    )
  }

  predicate isSink(DataFlow::Node n) { isPathSinkArg(n) }

  predicate isBarrier(DataFlow::Node n) {
    isSanitized(n)
    or
    exists(Method m, MethodCall gate |
      m = n.getEnclosingCallable() and
      gate.getEnclosingCallable() = m and
      enforcesUriPermission(gate)
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node src, DataFlow::Node dst) {
    exists(MethodCall call, Method caller, Method helper, int i, Method opener |
      isCpOpenOverrideWithCatalogRow(opener) and
      caller.getDeclaringType().getPackage() = opener.getDeclaringType().getPackage() and
      isSamePackageHelperCall(caller, helper, call) and
      src.asExpr() = call.getArgument(i) and
      dst.asParameter() = helper.getParameter(i)
    )
  }
}

module Q1BFlow = TaintTracking::Global<Q1BConfig>;

from DataFlow::Node source, DataFlow::Node sink
where Q1BFlow::flow(source, sink)
select sink,
  "Q1 (b): Uri $@ of CP open* override reaches path-construction sink " +
  "through same-package helper chain (no sanitizer, no UriPermission gate).",
  source, source.toString()
