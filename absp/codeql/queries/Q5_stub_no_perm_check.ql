/**
 * @name Q5: Stub method reaches sink via call chain with no permission/UID gate
 * @description The dragnet, cross-method version. A method on a Stub-
 *              extending class can reach (via call-graph) a path-
 *              construction sink — `new File(...)`, `ParcelFileDescriptor
 *              .open(...)`, `new FileInputStream(...)` — through at
 *              least one call chain on which no method has a
 *              permission/UID gate (`isPermissionOrUidGate`).
 *
 *              Uses AttackSurface's `sinkReachableFromStubUngated`
 *              call-graph predicate. The sink can sit any number of
 *              hops away from the Stub method; the gate is suppressed
 *              if ANY method on the chain has one. This catches CVEs
 *              where the fix adds a perm-check in the caller and the
 *              sink lives in a callee — the bulk pattern in the
 *              calibration corpus.
 *
 * @kind problem
 * @id absp/stub-no-perm-check
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/Q5
 */

import java
import lib.AttackSurface
import lib.TrustGates

/**
 * Path-construction sink shapes for Q5. Mirrors `q5InteriorSinkCall`
 * in AttackSurface.qll; declared here so the query's `from-where`
 * clause can name the bound sink expression.
 */
predicate isQ5SinkCall(Expr e) {
  e instanceof ConstructorCall and
  e.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "File") and
  e.(ConstructorCall).getNumArgument() = 2
  or
  exists(MethodCall mc | mc = e |
    mc.getMethod().hasName("open") and
    mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "ParcelFileDescriptor")
  )
  or
  e instanceof ConstructorCall and
  e.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "FileInputStream")
}

from Method sinkMethod, Expr sink
where
  // Sink-bearing method reachable from any Stub via an ungated
  // (perm_uid-kind) call chain.
  sinkReachableFromStubUngated(sinkMethod, "perm_uid") and
  sink.getEnclosingCallable() = sinkMethod and
  isQ5SinkCall(sink)
select sink,
  "Q5: path-construction sink in " + sinkMethod.getName() + " on " +
  sinkMethod.getDeclaringType().getName() +
  " is reachable from a Stub method via a call chain with no " +
  "permission/UID gate."
