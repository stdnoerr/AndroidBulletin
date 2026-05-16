/**
 * @name Q1: Path injection into a privileged file op
 * @description Two structural variants in one query:
 *
 *              Q1.a — direct path-construction sink. A formal parameter of
 *                     a method on a Stub or ContentProvider subclass flows
 *                     into a `new_File` / `path_resolve` / `paths_get`
 *                     catalog row without passing through a sanitizer.
 *
 *              Q1.b — ContentProvider override delegating into a same-
 *                     PACKAGE helper. Uri parameter of an `openFile` /
 *                     `openAssetFile` / `openTypedAssetFile` override
 *                     flows, through multi-hop same-package calls, into
 *                     a path-construction sink. Suppressed by either a
 *                     sanitizer or a `enforcesUriPermission` gate.
 *
 *              The two configs are MERGED here (single Global, single
 *              PathGraph). Both variants produce edge-labelled paths so
 *              the validate harness can match on (source_method,
 *              sink_line) tuples derived from the calibration CVE patch.
 *
 *              NB: ran as @kind path-problem in an earlier iteration —
 *              PathGraph emission against the full-AOSP-tree validation
 *              DBs ran >1 hr per side and didn't fit acceptance-cycle
 *              budgets. Reverted to @kind problem; per-path acceptance
 *              is deferred. Q1's calibration uses count-in-fix-files
 *              heuristic with documented caveat.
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

// --------------------------------------------------------------------------
// Sink shape: argument node of a path-construction catalog row.
// --------------------------------------------------------------------------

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

// --------------------------------------------------------------------------
// CP-open override + same-package helper hop primitives (Q1.b).
// --------------------------------------------------------------------------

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

// --------------------------------------------------------------------------
// Merged Q1.a + Q1.b config — one PathGraph for both.
// --------------------------------------------------------------------------

private module Q1Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    // Q1.a source: any exposed-class parameter of an interesting type.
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
    or
    // Q1.b source: Uri parameter of a CP-open* override.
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
    // UriPermission gate on the enclosing method suppresses Q1.b flows.
    // Q1.a doesn't typically traverse openFile overrides, so this barrier
    // only fires meaningfully on Q1.b paths.
    exists(Method m, MethodCall gate |
      m = n.getEnclosingCallable() and
      gate.getEnclosingCallable() = m and
      enforcesUriPermission(gate)
    )
  }

  /**
   * Q1.b's multi-hop step from any same-package method into a helper
   * it directly calls. Scoped to the package containing the CP open*
   * override; each hop must stay within that package.
   *
   * In practice this widens ONLY Q1.b's paths (Q1.a sources are Stub
   * method parameters whose enclosing packages typically differ from
   * the CP-open package, so this step doesn't add Q1.a edges).
   */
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

module Q1Flow = TaintTracking::Global<Q1Config>;

from DataFlow::Node source, DataFlow::Node sink
where Q1Flow::flow(source, sink)
select sink,
  "Q1: caller-supplied $@ flows into a path-construction sink " +
  "(no sanitizer or URI-permission gate on path).",
  source, source.toString()
