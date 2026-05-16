/**
 * @name Q4: Caller identity cleared before any caller-authentication gate
 * @description A Stub method calls Binder.clearCallingIdentity (or
 *              Binder.withCleanCallingIdentity wrapper) BEFORE any
 *              caller-trust gate runs, AND reaches a sink (any catalog
 *              row) via a call chain where no method on the chain
 *              authenticates the caller. The sink does not need to be
 *              in the same method as the clearCallingIdentity — the
 *              fix often adds the auth gate in the caller and the sink
 *              stays in the callee.
 *
 *              The cross-method analysis uses AttackSurface's
 *              `sinkReachableFromQ4Stub` predicate (call-graph
 *              transitive closure with auth-gate gating). No
 *              TaintTracking — just method-level reachability with
 *              auth-gate suppression.
 *
 * @kind problem
 * @id absp/clear-identity-no-auth
 * @problem.severity warning
 * @security-severity 8.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/Q4
 */

import java
import lib.Sinks
import lib.AttackSurface
import lib.TrustGates

/**
 * Holds if `m` contains a catalog row (any sink type, but not the
 * `binder_stub_reaches_sink` summary). This is the "sink-bearing
 * method" — the leaf of the call-graph chain Q4 traces from a Stub.
 */
predicate methodContainsAnyCatalogSink(Method m) {
  exists(string f, int ln, string stype |
    catalogSink(f, ln, stype, _, _, _) and
    stype != "binder_stub_reaches_sink" and
    m.getFile().getRelativePath() = f and
    m.getLocation().getStartLine() <= ln and
    ln <= m.getBody().getLocation().getEndLine()
  )
}

from Method sinkMethod, Expr sink, string f, int ln, string sinkType
where
  // Cross-method: some Q4-unauthenticated Stub method reaches sinkMethod
  // via an ungated (auth-kind) call chain.
  sinkReachableFromQ4Stub(sinkMethod) and
  // Sinks: catalog rows whose enclosing method is sinkMethod.
  catalogSink(f, ln, sinkType, _, _, _) and
  sinkType != "binder_stub_reaches_sink" and
  sink.getFile().getRelativePath() = f and
  sink.getLocation().getStartLine() = ln and
  sink.getEnclosingCallable() = sinkMethod
select sink,
  "Q4: Stub method clears caller identity without first authenticating; " +
  "reaches sink (" + sinkType + ") in " + sinkMethod.getName() + " on " +
  sinkMethod.getDeclaringType().getName() +
  " via an ungated call chain."
