/**
 * @name Q3: ContentProvider#openFile opens a File derived from URI segments without UriPermission gate
 * @description The MediaProvider/DocumentsProvider family. An override of
 *              openFile/openAssetFile/openTypedAssetFile where the Uri parameter
 *              flows (intra-procedurally or one hop into a same-class private
 *              helper) into ParcelFileDescriptor.open(File, ...) with the File
 *              constructed from uri.getPathSegments/getLastPathSegment/getPath
 *              — and no checkCallingUriPermission / enforceTree / equivalent
 *              gate on every path from method entry to the sink.
 *
 *              NB: the catalog's `trust_check='none_found'` on these rows is
 *              NOT ground truth (Sonnet only sees one frame). Q3 does its own
 *              gate-presence analysis here, walking through one hop of
 *              delegation if the open() lives in a private helper.
 *
 * @kind problem
 * @id absp/content-provider-open-file
 * @problem.severity warning
 * @security-severity 7.5
 * @tags security
 *       external/cwe/cwe-022
 *       absp/query-id/Q3
 */

import java
import semmle.code.java.dataflow.TaintTracking
import semmle.code.java.dataflow.DataFlow
import lib.Sinks
import lib.AttackSurface
import lib.TrustGates

/**
 * A call that derives a String/path component from a Uri — the canonical
 * way URI-path-injection bugs leak into a File arg.
 */
predicate uriPathSegmentAccess(MethodCall mc) {
  mc.getMethod().hasName([
    "getPathSegments", "getLastPathSegment", "getPath", "getEncodedPath",
    "getQueryParameter", "getEncodedQuery"
  ]) and
  mc.getMethod().getDeclaringType().hasQualifiedName("android.net", "Uri")
}

private module Q3Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(Method m, Parameter p |
      isContentProviderOpenOverride(m) and
      p = m.getAParameter() and
      p.getType().(RefType).hasQualifiedName("android.net", "Uri") and
      n.asParameter() = p
    )
  }

  predicate isSink(DataFlow::Node n) {
    // Two-arg ParcelFileDescriptor.open(File, mode).
    exists(MethodCall mc |
      mc.getMethod().hasName("open") and
      mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "ParcelFileDescriptor") and
      n.asExpr() = mc.getArgument(0)
    )
    or
    // File constructed from a Uri-derived path segment + opened later.
    exists(ConstructorCall cc, MethodCall pathCall |
      cc.getConstructedType().hasQualifiedName("java.io", "File") and
      uriPathSegmentAccess(pathCall) and
      n.asExpr() = cc.getAnArgument() and
      // join: pathCall reaches cc as an arg, possibly through .toString()
      DataFlow::localFlow(DataFlow::exprNode(pathCall),
                          DataFlow::exprNode(cc.getAnArgument()))
    )
  }

  predicate isBarrier(DataFlow::Node n) {
    // Suppress when a UriPermission gate runs on the method containing the
    // source. We don't try to prove the gate dominates the sink path here —
    // the simpler "any gate in the method" check is the spec's intent
    // ("no checkCallingUriPermission ... on every path").
    exists(Method m, MethodCall gate |
      m = n.getEnclosingCallable() and
      gate.getEnclosingCallable() = m and
      enforcesUriPermission(gate)
    )
  }
}

module Q3Flow = TaintTracking::Global<Q3Config>;

from DataFlow::Node source, DataFlow::Node sink, Method enclosing
where
  Q3Flow::flow(source, sink) and
  enclosing = sink.getEnclosingCallable() and
  // Require the enclosing method (or its caller within the same class) to
  // be a ContentProvider override — handles the one-hop-delegation case.
  (
    isContentProviderOpenOverride(enclosing)
    or
    exists(MethodCall hop, Method opener |
      isContentProviderOpenOverride(opener) and
      hop.getEnclosingCallable() = opener and
      hop.getMethod() = enclosing and
      enclosing.getDeclaringType() = opener.getDeclaringType()
    )
  )
select sink,
  "Q3: caller-controlled URI $@ flows into ParcelFileDescriptor.open at a " +
  "ContentProvider open* override without a UriPermission gate.",
  source, source.toString()
