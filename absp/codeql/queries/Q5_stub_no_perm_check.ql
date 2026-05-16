/**
 * @name Q5: Stub method reaches catalog sink with untrusted params and no permission/UID gate
 * @description The dragnet. A method on a *.Stub-extending class whose
 *              body intra-procedurally reaches a path-construction sink,
 *              with no permission/UID gate in the method body.
 *
 *              The source predicate is `AttackSurface::stubReachesUntrustedSink`,
 *              which is derived DIRECTLY from the DB rather than the PR3
 *              catalog. This eliminates the version-drift failure mode where
 *              the catalog (built at android-16.0.0_r4) and a per-CVE
 *              validation DB (built at an older SHA) disagree on
 *              (file, function, lineno) tuples — `hasBinderStubSummaryRow`
 *              silently returned empty in the prior smoke against
 *              CVE-2024-34738's pre-fix DB, masking the bug entirely.
 *
 *              Expected to produce the bulk of PR4 candidates. If this
 *              query alone exceeds 500 candidates, tighten with high-
 *              confidence catalog rows (see Sinks::isCatalogRowHighConfidence).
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

from Method m, Expr sink
where
  // Stub method whose body reaches a path-construction sink. Derived
  // directly from the DB — no catalog dependency.
  stubReachesUntrustedSink(m) and
  sink.getEnclosingCallable() = m and
  (
    // Same shapes the predicate accepts; bind one sink expr per result
    // so the output points at the sink line.
    sink instanceof ConstructorCall and
    sink.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "File") and
    sink.(ConstructorCall).getNumArgument() = 2
    or
    exists(MethodCall mc | mc = sink |
      mc.getMethod().hasName("open") and
      mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "ParcelFileDescriptor")
    )
    or
    sink instanceof ConstructorCall and
    sink.(ConstructorCall).getConstructedType().hasQualifiedName("java.io", "FileInputStream")
  ) and
  // No permission/UID gate anywhere in the method body. Cheap method-
  // level check; precision tradeoff documented in PR4 spec.
  not methodContainsGate(m)
select sink,
  "Q5: Stub method '" + m.getName() + "' on " + m.getDeclaringType().getName() +
  " reaches a path-construction sink with no permission/UID gate in body."
