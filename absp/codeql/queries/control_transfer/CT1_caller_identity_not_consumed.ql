/**
 * @name CT1: control-transfer sink with caller-identity not consumed
 * @description Per the PR 4.6 maintainer-revised brief (2026-05-19), CT
 *              collapses to a single query whose gate predicate
 *              recognises the five verified gate idioms in one
 *              disjunction. A Stub or ContentProvider method reaches a
 *              control_transfer catalog row via call-graph closure, and
 *              at least one path through the chain has no
 *              caller-identity consumption — i.e., the captured caller
 *              UID/PID is neither verified nor propagated to the
 *              transfer site.
 *
 *              Gate idioms covered (full sketch in
 *              ControlTransferGates.qll::isCallerIdentityConsumed):
 *                (a) perm-check call dominates sink (1-arg / 3-arg /
 *                    @EnforcePermission / enforceNotIsolatedCaller)
 *                (b) equality test of caller-identity dominates sink
 *                    (callingUid == ownerUid / SYSTEM_UID)
 *                (c) caller-identity expression passed as sink argument
 *                    directly
 *                (d) named caller-identity predicate (isCaller*, isCore,
 *                    isSystemApp) dominates sink with caller-identity arg
 *                (e) caller-identity expression consumed by
 *                    setRealCalling{Uid,Pid} or setCalling{Uid,Pid,...}
 *                    builder setter
 *
 *              The call-graph closure uses the existing
 *              `reachableUngatedByKind(_, _, "control_transfer")`
 *              primitive from AttackSurface.qll; gating happens at
 *              method level via `methodConsumesCallerIdentity`.
 *
 * @kind problem
 * @id absp/control-transfer-no-caller-consumption
 * @problem.severity warning
 * @security-severity 8.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/CT1
 */

import java
import lib.AttackSurface
import lib.ControlTransferSinks

from Method sinkMethod, Expr sink, string sinkType
where
  // Sink is a control_transfer catalog row in `sinkMethod`'s body.
  isControlTransferCatalogRow(sink, sinkType) and
  sink.getEnclosingCallable() = sinkMethod and
  // Some Stub OR ContentProvider subclass method reaches `sinkMethod`
  // through a call chain in which no method consumes caller identity.
  sinkReachableFromExposedUngated(sinkMethod, "control_transfer")
select sink,
  "CT1: control-transfer sink (" + sinkType + ") in " + sinkMethod.getName() +
  " on " + sinkMethod.getDeclaringType().getName() +
  " is reachable from an exposed entry point via a call chain with no " +
  "caller-identity consumption."
