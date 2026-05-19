/**
 * @name CT1: control-transfer sink with caller-identity not consumed (path-problem)
 * @description PR 4.6.1 reformulation — emit each
 *              (Stub entry, intermediate methods..., sink) path
 *              separately so the validate harness can do per-path
 *              acceptance:
 *                "at least one (entry, sink) path that fires pre-fix
 *                 no longer fires post-fix at sink_file."
 *
 *              The PR 4.6 @kind problem form reported the function
 *              that *contains the sink call*, not the entry-point.
 *              When a sink was reached from multiple entry points
 *              (CVE-2025-48627's startActivityAsUser pattern), gating
 *              one entry didn't change the sinkMethod's reachability
 *              set and CT1 looked unchanged across pre/post. Per-path
 *              SARIF reveals the path through the gated entry
 *              disappearing.
 *
 *              Gate predicate is unchanged from PR 4.6
 *              (`isCallerIdentityConsumed`); only the path emission
 *              changes here. See ControlTransferPathGraph.qll for the
 *              call-chain graph + the `ungatedCallEdge` edge filter.
 *
 * @kind path-problem
 * @id absp/control-transfer-no-caller-consumption
 * @problem.severity warning
 * @security-severity 8.0
 * @tags security
 *       external/cwe/cwe-862
 *       absp/query-id/CT1
 */

import java
import lib.ControlTransferPathGraph

from CtPathNode source, CtPathNode sink, Expr sinkExpr, string sinkType
where
  isCtSource(source) and
  isCtSinkNode(sink) and
  sinkExpr = sink.asSinkExpr() and
  isControlTransferCatalogRow(sinkExpr, sinkType) and
  edges+(source, sink)
select sinkExpr, source, sink,
  "CT1: control-transfer sink (" + sinkType + ") at " +
  sinkExpr.getEnclosingCallable().getName() +
  " is reachable from " + source.toString() +
  " via a call chain with no caller-identity consumption."
