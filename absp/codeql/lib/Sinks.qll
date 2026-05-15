/**
 * Sinks.qll — bridge between the PR3 catalog (data/sinks.json) and CodeQL
 * via a custom data extension.
 *
 * The PR3 sweep emits one row per (file, function, lineno, sink_type) tuple.
 * `absp codeql sync` regenerates extensions/sinks.model.yml with those rows;
 * this library exposes them as an extensible predicate that queries can
 * consume.
 *
 * Queries use:
 *   import absp.codeql.lib.Sinks
 *   ...
 *   isCatalogRowOfType(expr, "new_File")
 *
 * The matching strategy: rows record AOSP-root-relative file paths. CodeQL
 * Location.getFile().getRelativePath() returns source-root-relative paths
 * when the DB was built with --source-root pointing at the same aosp-root.
 * That makes the join exact.
 */

import java

/**
 * Extensible predicate populated from extensions/sinks.model.yml.
 *
 * Tuple shape:
 *   file       — AOSP-root-relative path (e.g. "frameworks-base/.../X.java")
 *   lineno     — 1-based line number of the sink callsite
 *   sinkType   — one of the PR3 SINK_TYPES enum values
 *   function   — enclosing method name (informational; not used for matching)
 *   trustCheck — last classifier verdict (informational; queries do their
 *                own gate analysis via TrustGates.qll)
 *   confidence — "low" | "medium" | "high"
 */
extensible predicate catalogSink(
  string file, int lineno, string sinkType,
  string function, string trustCheck, string confidence
);

/**
 * Holds if `e` is a catalog row of the given sink type. The match is on
 * (file, line) — CodeQL's Location uses 1-based lines, which matches the
 * sweep's emit format.
 *
 * Validation mode: a wildcard tuple with file="*", lineno=0 disables the
 * (file, line) narrowing for the given sinkType — every AST-shape sink of
 * that type becomes a catalog hit. `absp codeql validate` injects these
 * tuples via a temporary data-extension YAML so the queries can run
 * usefully against pre-fix DBs whose line numbers don't match the
 * production catalog.
 */
predicate isCatalogRowOfType(Expr e, string sinkType) {
  exists(string f, int ln |
    catalogSink(f, ln, sinkType, _, _, _) and
    e.getFile().getRelativePath() = f and
    e.getLocation().getStartLine() = ln
  )
  or
  catalogSink("*", 0, sinkType, _, _, _)
}

/**
 * Convenience: catalog row of any type.
 */
predicate isAnyCatalogSink(Expr e) {
  exists(string st | isCatalogRowOfType(e, st))
}

/**
 * Catalog row with high classifier confidence — used by Q5 to tighten the
 * dragnet when low/medium confidence rows produce too many candidates.
 */
predicate isCatalogRowHighConfidence(Expr e, string sinkType) {
  exists(string f, int ln |
    catalogSink(f, ln, sinkType, _, _, "high") and
    e.getFile().getRelativePath() = f and
    e.getLocation().getStartLine() = ln
  )
}

/**
 * Holds if `m` is the enclosing method of a catalog row, irrespective of
 * sink type. Used by Q5 (binder_stub_reaches_sink summary rows).
 */
predicate enclosesCatalogSink(Method m) {
  exists(Expr e |
    isAnyCatalogSink(e) and
    e.getEnclosingCallable() = m
  )
}

/**
 * Holds if `m` is the enclosing method of a catalog row whose
 * `binder_stub_reaches_sink` summary exists for it.
 *
 * Tolerates a small window above the method signature line because the PR3
 * sweep occasionally emits the line of a preceding @Override annotation
 * instead of the signature line. CodeQL's `Method.getStartLine()` returns
 * the signature line; the catalog may sit a few lines higher.
 */
predicate hasBinderStubSummaryRow(Method m) {
  exists(string f, int ln |
    catalogSink(f, ln, "binder_stub_reaches_sink", _, _, _) and
    m.getFile().getRelativePath() = f and
    m.getLocation().getStartLine() - 5 <= ln and
    ln <= m.getBody().getLocation().getEndLine()
  )
}
