/**
 * Test harness query — for every call to a method declared on Sinks
 * (the synthetic sink stubs), report the file + line + whether
 * `isCallerIdentityConsumed` fires. The Python driver parses the
 * SARIF and compares against per-fixture expectations.
 *
 * @kind problem
 * @id absp/test/gate-predicate
 * @problem.severity warning
 * @tags absp/test
 *       absp/query-id/CT_TEST
 */
import java
import lib.ControlTransferGates

from MethodCall sink, Method enclosing, string verdict
where
  sink.getMethod().getDeclaringType().hasName("Sinks") and
  enclosing = sink.getEnclosingCallable() and
  (
    isCallerIdentityConsumed(enclosing, sink) and verdict = "GATED"
    or
    not isCallerIdentityConsumed(enclosing, sink) and verdict = "UNGATED"
  )
select sink, verdict + ": " + enclosing.getDeclaringType().getName() +
              "::" + enclosing.getName() + " -> " + sink.getMethod().getName()
