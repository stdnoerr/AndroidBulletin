/**
 * ControlTransferPathGraph.qll — call-chain PathGraph for CT1's
 * @kind path-problem reformulation (PR 4.6.1).
 *
 * Why a custom PathGraph and not `semmle.code.java.dataflow.DataFlow`?
 * CT1 is a call-graph-reachability query, not a taint-flow query.
 * Forcing it through TaintTracking would either lose the per-method
 * gate filter or require synthetic taint sources at every Stub method
 * body — both worse than rolling a small custom graph.
 *
 * Graph shape:
 *   - Nodes are either a `Method` (entry or intermediate) or an
 *     `Expr` (the sink catalog row).
 *   - Edges go from caller Method to callee Method along direct call
 *     edges (with both endpoints ungated for `control_transfer`), and
 *     from a Method to the sink Expr it lexically contains.
 *   - Sources are methods on exposed classes (Stub or ContentProvider
 *     subclasses) that are themselves ungated.
 *   - Sinks are Expr nodes corresponding to a `control_transfer`
 *     catalog row.
 *
 * The graph is the PR 4.6 `reachableUngatedByKind(_, _, "control_transfer")`
 * relation, decomposed into edges that the @kind path-problem SARIF
 * emitter can walk. Per-(source, sink) findings are what the validate
 * harness diffs on for the PR 4.6.1 acceptance criterion.
 */

import java
import lib.AttackSurface
import lib.ControlTransferSinks
import lib.ControlTransferGates as CTG

/**
 * Holds if `caller` is a method whose body has a direct call to
 * `callee`, AND neither endpoint has a caller-identity-consumption
 * gate. This is the in-graph edge for call-graph reachability with
 * gate suppression.
 */
predicate ungatedCallEdge(Method caller, Method callee) {
  exists(MethodCall mc |
    mc.getEnclosingCallable() = caller and
    mc.getMethod() = callee and
    callee.fromSource() and
    exists(callee.getBody())
  ) and
  not methodHasGate(caller, "control_transfer") and
  not methodHasGate(callee, "control_transfer")
}

/**
 * Sources for the path query — methods on an exposed (Stub or CP
 * subclass) class that don't already have a gate themselves.
 */
predicate isCtEntry(Method m) {
  isMethodOnExposedClass(m) and
  not methodHasGate(m, "control_transfer")
}

/**
 * Tuple type for the path graph: either a Method node (entry or
 * intermediate) or a sink expression node. Going through `newtype`
 * lets us mix the two QL types into a single graph that path-problem
 * SARIF emission can walk.
 */
newtype TCtPathNode =
  TCtMethod(Method m) { isCtEntry(m) or exists(Method e | isCtEntry(e) and ungatedCallEdge*(e, m)) }
  or
  TCtSink(Expr e, Method enc) {
    isAnyControlTransferCatalogRow(e) and
    e.getEnclosingCallable() = enc and
    exists(Method entry | isCtEntry(entry) and ungatedCallEdge*(entry, enc))
  }

/**
 * Path-graph node. Exposes `toString` + `getLocation` per @kind
 * path-problem contract; the SARIF emitter walks these for the
 * codeFlow array on every result.
 */
class CtPathNode extends TCtPathNode {
  string toString() {
    exists(Method m | this = TCtMethod(m) |
      result = m.getDeclaringType().getName() + "::" + m.getName()
    )
    or
    exists(Expr e, Method enc | this = TCtSink(e, enc) |
      result = "sink in " + enc.getDeclaringType().getName() + "::" + enc.getName()
    )
  }

  Location getLocation() {
    exists(Method m | this = TCtMethod(m) | result = m.getLocation())
    or
    exists(Expr e | this = TCtSink(e, _) | result = e.getLocation())
  }

  /** Helper: the underlying Method if this is a method node. */
  Method asMethod() { this = TCtMethod(result) }

  /** Helper: the underlying Expr if this is a sink node. */
  Expr asSinkExpr() { this = TCtSink(result, _) }
}

/**
 * Edges in the call-chain PathGraph. The @kind path-problem SARIF
 * emitter walks these to materialise codeFlow entries.
 */
query predicate edges(CtPathNode a, CtPathNode b) {
  // Method -> Method via ungated direct call.
  exists(Method ma, Method mb |
    a = TCtMethod(ma) and b = TCtMethod(mb) and
    ungatedCallEdge(ma, mb)
  )
  or
  // Method -> Sink within the same method body.
  exists(Method enc, Expr sink |
    a = TCtMethod(enc) and b = TCtSink(sink, enc)
  )
}

/** Source predicate — a CtPathNode that is an exposed entry method. */
predicate isCtSource(CtPathNode n) {
  exists(Method m | n = TCtMethod(m) | isCtEntry(m))
}

/** Sink predicate — a CtPathNode that wraps a catalog sink expression. */
predicate isCtSinkNode(CtPathNode n) { exists(Expr e | n = TCtSink(e, _)) }
