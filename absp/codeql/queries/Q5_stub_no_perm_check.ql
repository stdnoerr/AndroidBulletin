/**
 * @name Q5: Stub method reaches a catalog sink with untrusted params and no permission/UID gate
 * @description The dragnet. A method on a *.Stub-extending class whose
 *              (file, function) appears in a `binder_stub_reaches_sink`
 *              catalog row, where the method body contains a sink row with
 *              `untrusted_params != []` and no permission/UID gate.
 *
 *              Expected to produce the bulk of PR4 candidates. The PR3
 *              catalog pre-filter (only Stub-extending classes) keeps the
 *              source set tractable. If this query alone exceeds 500
 *              candidates, tighten with `isCatalogRowHighConfidence`.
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
import lib.Sinks
import lib.AttackSurface
import lib.TrustGates

from Method m, Expr sink, string sinkType, string f, int ln, string functionName, string trustCheck, string confidence
where
  isMethodOnExposedClass(m) and
  extendsAidlStub(m.getDeclaringType()) and
  // Method's enclosing catalog summary row exists (binder_stub_reaches_sink).
  hasBinderStubSummaryRow(m) and
  // A catalog row in the method body, of a non-summary type, with non-empty
  // untrusted params.
  catalogSink(f, ln, sinkType, functionName, trustCheck, confidence) and
  sinkType != "binder_stub_reaches_sink" and
  sink.getFile().getRelativePath() = f and
  sink.getLocation().getStartLine() = ln and
  sink.getEnclosingCallable() = m and
  // No permission/UID gate anywhere in the method body. Cheaper than full
  // CFG-dominator analysis; precision tradeoff is documented in PR4 spec.
  not methodContainsGate(m)
select sink,
  "Q5: Stub method '" + m.getName() + "' on " + m.getDeclaringType().getName() +
  " reaches catalog sink (type=" + sinkType + ", confidence=" + confidence +
  ") with no permission/UID gate in body."
