/**
 * @name SM1: Stub/CP method mutates privileged state through an authority-ungated chain
 * @description Single-query collapse of the originally-planned SM1/SM2/SM3
 *              (per the PR4.5 brief revision). A method on a Stub-
 *              extending class OR a ContentProvider subclass reaches a
 *              state_mutation catalog row via call-graph closure, and
 *              at least one reachability path is *ungated* — no method
 *              on the chain has a state-mutation authority gate.
 *
 *              The gate set is wider than file_uri's TrustGates and
 *              includes (per the 5 verified calibration patches):
 *                - 1-arg enforceCallingPermission / checkCallingPermission
 *                - Provider 3-arg enforceCallingPermission(uri, extras, write)
 *                - Context.checkPermission(perm, pid, uid) (CVE-2024-34738)
 *                - @EnforcePermission-emitted X_enforcePermission helpers
 *                - UriGrantsManagerInternal.checkGrantUriPermission
 *                  and look-alike wrappers (CVE-2024-31319)
 *                - Named caller-package verifiers (enforceCallingPackage,
 *                  CVE-2023-40105)
 *                - Isolated/sandbox process rejection
 *                  (enforceNotIsolatedCaller, Process.isSdkSandboxUid)
 *                  (CVE-2023-21117)
 *                - Binder.getCallingUid() == Process.SYSTEM_UID equality
 *
 *              SM1 deliberately accepts CP-subclass entry points (not just
 *              AIDL Stubs) because state_mutation hits in MediaProvider
 *              (CVE-2024-43089) live on a CP subclass.
 *
 * @kind problem
 * @id absp/state-write-no-gate
 * @problem.severity warning
 * @security-severity 8.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/SM1
 */

import java
import lib.AttackSurface
import lib.StateMutationSinks
import lib.TrustGates

from Method sinkMethod, Expr sink, string sinkType
where
  // Sink is a state_mutation catalog row in `sinkMethod`'s body.
  isStateMutationCatalogRow(sink, sinkType) and
  sink.getEnclosingCallable() = sinkMethod and
  // Some Stub OR ContentProvider subclass method reaches `sinkMethod`
  // through a call chain with no state-mutation authority gate.
  sinkReachableFromExposedUngated(sinkMethod, "state_perm")
select sink,
  "SM1: state-mutation sink (" + sinkType + ") in " + sinkMethod.getName() +
  " on " + sinkMethod.getDeclaringType().getName() +
  " is reachable from an exposed entry point via a call chain with no " +
  "state-mutation authority gate."
