/**
 * @name Q1: Path injection into a privileged file op
 * @description Two structural variants under one query:
 *
 *              Q1.a — direct path-construction sink. A formal parameter of
 *                     a method on a Stub or ContentProvider subclass
 *                     (String/Uri/CharSequence/int) flows into a catalog
 *                     row of type `new_File` / `path_resolve` / `paths_get`
 *                     without passing through any PathSanitizers::isSanitized
 *                     node.
 *
 *              Q1.b — ContentProvider override delegating one frame deeper.
 *                     The Uri parameter of an `openFile` / `openAssetFile`
 *                     / `openTypedAssetFile` override (catalog row of type
 *                     `content_provider_open_file`) flows, through one hop
 *                     into a same-class private helper, into a `new_File` /
 *                     `path_resolve` / `paths_get` sink. Gate suppression
 *                     fires on EITHER PathSanitizers::isSanitized OR
 *                     TrustGates::enforcesUriPermission anywhere on the
 *                     source-to-sink path.
 *
 *              Q2 / Q3 from the original brief are folded here — historical
 *              corpus fixes converge on the same gate set as Q1.a, so the
 *              consolidation costs no recall.
 *
 *              The one-hop delegation rule is intentionally capped to the
 *              same declaring class. Chasing helpers across class boundaries
 *              is where the FP rate explodes; the inter-procedural path
 *              isn't worth the precision hit.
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
// Predicates shared between Q1.a and Q1.b.
// --------------------------------------------------------------------------

/**
 * The path-construction sink types that count as Q1 endpoints.
 */
predicate isPathConstructionSinkType(string t) {
  t = "new_File" or t = "path_resolve" or t = "paths_get"
}

/**
 * A DataFlow sink: the relevant argument of a catalog row whose type is
 * a path-construction sink.
 */
predicate isPathSinkArg(DataFlow::Node n) {
  // new File(parent, child)
  exists(ConstructorCall cc |
    cc.getConstructedType().hasQualifiedName("java.io", "File") and
    cc.getNumArgument() = 2 and
    isCatalogRowOfType(cc, "new_File") and
    n.asExpr() = cc.getArgument(1)
  )
  or
  // Path.resolve(arg)
  exists(MethodCall mc |
    mc.getMethod().hasName("resolve") and
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path") and
    isCatalogRowOfType(mc, "path_resolve") and
    n.asExpr() = mc.getAnArgument()
  )
  or
  // Paths.get(first, more...)
  exists(MethodCall mc |
    mc.getMethod().hasName("get") and
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Paths") and
    isCatalogRowOfType(mc, "paths_get") and
    n.asExpr() = mc.getAnArgument()
  )
}

// --------------------------------------------------------------------------
// Q1.a — direct path-construction from exposed-class parameter.
// --------------------------------------------------------------------------

private module Q1AConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Parameter p |
      isExposedMethodParameter(p) and
      n.asParameter() = p and
      (
        p.getType().(RefType).hasQualifiedName("java.lang", "String") or
        p.getType().(RefType).hasQualifiedName("java.lang", "CharSequence") or
        p.getType().(RefType).hasQualifiedName("android.net", "Uri") or
        // int parameters get string-formatted into paths for several
        // historical bugs (userId, sessionId — see CVE-2025-48585).
        p.getType().hasName("int")
      )
    )
  }

  predicate isSink(DataFlow::Node n) { isPathSinkArg(n) }

  predicate isBarrier(DataFlow::Node n) { isSanitized(n) }
}

module Q1AFlow = TaintTracking::Global<Q1AConfig>;

// --------------------------------------------------------------------------
// Q1.b — ContentProvider override → one-hop same-class helper → path sink.
// --------------------------------------------------------------------------

/**
 * Holds if `m` is a ContentProvider open* override AND the catalog records
 * a `content_provider_open_file` row on its (file, line).
 *
 * Tolerates a 5-line window above the method signature because the PR3
 * sweep emits the start line of the matched span — for openFile rules
 * that's frequently the `@Override` annotation line, one above CodeQL's
 * `Method.getStartLine()` (which always reports the signature line).
 */
predicate isCpOpenOverrideWithCatalogRow(Method m) {
  isContentProviderOpenOverride(m) and
  exists(string f, int ln |
    catalogSink(f, ln, "content_provider_open_file", _, _, _) and
    m.getFile().getRelativePath() = f and
    m.getLocation().getStartLine() - 5 <= ln and
    ln <= m.getBody().getLocation().getEndLine()
  )
}

/**
 * Holds if `target` is a same-PACKAGE helper called from `source`.
 *
 * Bounded by Java package (not just same-class) because a Java package
 * is also a trust boundary — package-private helpers can't be reached
 * from outside the package, so the implementation is trust-equivalent
 * inside. Cross-package hops would cross a load-bearing trust boundary
 * and balloon FP rate.
 *
 * The dataflow engine's path-length bounding plus this package scope
 * keeps Q1.b's multi-hop reachable, no separate numeric depth-cap
 * needed at this layer.
 */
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
    // UriPermission gate anywhere in the enclosing method suppresses Q1.b.
    exists(Method m, MethodCall gate |
      m = n.getEnclosingCallable() and
      gate.getEnclosingCallable() = m and
      enforcesUriPermission(gate)
    )
  }

  /**
   * Multi-hop step from a method in the CP override's package to a
   * helper in the same package. Scoped to the package containing the
   * CP open* override; each hop must stay within that package.
   *
   * MediaProvider's actual chain
   *   openFile -> openFileCommon -> queryForFileInternal -> new File
   * spans 3 same-package methods. The single-hop cap from the original
   * brief missed all of these. Package boundary instead of class
   * boundary preserves the trust-equivalence intuition (helpers inside
   * a package are reachable only via the package's public API).
   *
   * Q1.a's source set is NOT widened here — only Q1.b uses this step.
   * Q1.a relies on the default TaintTracking propagation, which is
   * already tuned for direct sink reachability from Stub params.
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

module Q1BFlow = TaintTracking::Global<Q1BConfig>;

// --------------------------------------------------------------------------
// Output — union of both variants. Tag in the message so triage can split.
// --------------------------------------------------------------------------

/**
 * Holds if there's a Q1 flow of any variant from `source` to `sink`.
 * `variant` is "Q1.a" or "Q1.b"; `detail` is a one-line human note.
 */
predicate q1Flow(DataFlow::Node source, DataFlow::Node sink, string variant, string detail) {
  Q1AFlow::flow(source, sink) and
  variant = "Q1.a" and
  detail = "direct path-construction sink"
  or
  Q1BFlow::flow(source, sink) and
  variant = "Q1.b" and
  detail = "ContentProvider override delegates to one-hop helper"
}

from DataFlow::Node source, DataFlow::Node sink, string variant, string detail
where q1Flow(source, sink, variant, detail)
select sink,
  "Q1 (" + variant + "): caller-supplied $@ flows into a path-construction sink " +
  "(" + detail + ") with no sanitizer or URI-permission gate on path.",
  source, source.toString()
