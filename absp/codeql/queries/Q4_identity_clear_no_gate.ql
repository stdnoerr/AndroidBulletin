/**
 * @name Q4: Caller identity cleared before any caller-authentication gate
 * @description A Stub method calls Binder.clearCallingIdentity() (or
 *              Binder.withCleanCallingIdentity wrapper) BEFORE any
 *              caller-trust gate runs, and then reaches a catalog sink
 *              with untrusted_params != []. Classic "elevate to
 *              system_server then act on caller-controlled input" bug.
 * @kind problem
 * @id absp/identity-clear-no-gate
 * @problem.severity warning
 * @security-severity 8.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/Q4
 */

import java
import semmle.code.java.dataflow.DataFlow
import lib.Sinks
import lib.AttackSurface
import lib.TrustGates

/**
 * Holds if `clearCall` is the first identity-clear in method `m`, and no
 * caller-authentication gate runs on any path from method entry to
 * `clearCall`.
 *
 * Approximation: we check that the textual line of `clearCall` is the
 * first such call in source-order, and that no `authenticatesCaller` call
 * occurs in `m` at an earlier line. This is line-order, not CFG-dominator
 * order — it's a cheap heuristic that catches the spec's intent ("on every
 * path") for the typical pattern (one clear early, gates later or absent).
 */
predicate clearBeforeAnyAuth(Method m, MethodCall clearCall) {
  isClearCallingIdentityCall(clearCall) and
  clearCall.getEnclosingCallable() = m and
  not exists(MethodCall gate |
    gate.getEnclosingCallable() = m and
    authenticatesCaller(gate) and
    gate.getLocation().getStartLine() <= clearCall.getLocation().getStartLine()
  )
}

/**
 * Holds if `sink` is a catalog row in the same method as `clearCall` and
 * reached after the clear in line order.
 *
 * NOTE: the catalog's untrusted_params field is NOT in the data extension
 * (the YAML omits the JSON-list column to keep tuples flat). Q4 treats
 * "the catalog row exists" as the necessary signal — Sonnet's PR3 filter
 * already separated rows with caller-controlled params from those without.
 */
predicate sinkReachedAfterClear(Method m, MethodCall clearCall, Expr sink) {
  exists(string stype, string f, int ln |
    catalogSink(f, ln, stype, _, _, _) and
    stype != "binder_stub_reaches_sink" and
    sink.getFile().getRelativePath() = f and
    sink.getLocation().getStartLine() = ln and
    sink.getEnclosingCallable() = m and
    sink.getLocation().getStartLine() >= clearCall.getLocation().getStartLine()
  )
}

from Method m, MethodCall clearCall, Expr sink
where
  isMethodOnExposedClass(m) and
  extendsAidlStub(m.getDeclaringType()) and
  clearBeforeAnyAuth(m, clearCall) and
  sinkReachedAfterClear(m, clearCall, sink)
select sink,
  "Q4: caller identity cleared at $@ in Stub method '" + m.getName() +
  "' before any caller-authentication gate; sink reaches catalog row with untrusted params.",
  clearCall, "clearCallingIdentity"
