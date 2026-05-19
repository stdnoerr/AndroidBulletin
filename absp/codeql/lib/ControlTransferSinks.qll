/**
 * ControlTransferSinks.qll — bridge between the PR 4.6 control_transfer
 * catalog (data/sinks-control-transfer.json) and CodeQL.
 *
 * Mirrors StateMutationSinks.qll's structure: a separate extensible
 * predicate `controlTransferSink` populated from a separate data
 * extension YAML (`extensions/sinks-control-transfer.model.yml`). The
 * three sink classes do not share a predicate so cross-class queries
 * cannot accidentally consume each other's rows.
 *
 *   import lib.ControlTransferSinks
 *   ...
 *   isControlTransferCatalogRow(expr, "input_transfer")
 */

import java

/**
 * Extensible predicate populated from
 * `extensions/sinks-control-transfer.model.yml`.
 *
 * Tuple shape (matches `absp.codeql.sync.write_sinks_model_yml`
 * payload for sink_class='control_transfer'):
 *   file        — AOSP-root-relative path
 *   lineno      — 1-based line of the sink callsite
 *   sinkType    — one of the PR 4.6 control_transfer sink types
 *                 (input_transfer, input_injection, activity_start,
 *                  pending_intent_override, process_kill, user_switch,
 *                  broadcast_as_user)
 *   function    — enclosing method name (informational)
 *   trustCheck  — last classifier verdict (informational)
 *   confidence  — 'low' | 'medium' | 'high'
 */
extensible predicate controlTransferSink(
  string file, int lineno, string sinkType,
  string function, string trustCheck, string confidence
);

/**
 * AST-shape predicate for control_transfer sinks. Mirrors the semgrep
 * patterns in `absp/sinks/rules-control-transfer.yml`. Used by
 * `isControlTransferCatalogRow` in validation mode (wildcard tuple)
 * where pre-fix DB line numbers don't match the production catalog
 * and a shape-only fallback is the only useful signal.
 *
 * Keep in sync with rules-control-transfer.yml — a new rule needs a
 * shape clause here too, or validation mode loses the new sink type.
 */
predicate isControlTransferSinkByShape(Expr e, string sinkType) {
  exists(MethodCall mc | mc = e |
    // input_transfer
    (sinkType = "input_transfer" and
     mc.getMethod().getName() in [
       "transferTouchGesture", "transferTouchFocus",
       "transferTouchInputToken",
       "transferToHost", "transferToEmbedded", "transferFromHost"
     ])
    or
    // input_injection
    (sinkType = "input_injection" and
     mc.getMethod().getName() in [
       "injectInputEvent", "injectInputEventToInputFilter",
       "dispatchInputEvent",
       "setInputFilter", "setObservedMotionEventSources"
     ])
    or
    // activity_start
    (sinkType = "activity_start" and
     mc.getMethod().getName() in [
       "startActivityAsUser", "startActivityAsCaller",
       "startNextMatchingActivity", "startActivityWithConfig",
       "startActivityFromRecents",
       // PR 4.6.2 — ActivityStarter Builder origin. CVE-2025-48627's
       // fix lives in the obtainStarter().set*().execute() chain.
       "obtainStarter"
     ])
    or
    // pending_intent_override
    (sinkType = "pending_intent_override" and
     (
       mc.getMethod().getName() in [
         "setPendingIntentLaunchFlags", "send"
       ] and
       // restrict the bare `send` shape to PendingIntent receivers so
       // we don't match every send() in the codebase
       (mc.getMethod().getName() = "setPendingIntentLaunchFlags" or
        mc.getQualifier().getType().(RefType).hasName("PendingIntent"))
       or
       // PR 4.6.2 — CVE-2023-20918's gated dispatch-time apply:
       //   finalIntent.addFlags(opts.getPendingIntentLaunchFlags())
       // Match a `.addFlags(...)` whose arg is a `.getPendingIntentLaunchFlags()`
       // call on something.
       mc.getMethod().getName() = "addFlags" and
       exists(MethodCall inner |
         inner = mc.getAnArgument() and
         inner.getMethod().getName() = "getPendingIntentLaunchFlags"
       )
     ))
    or
    // process_kill
    (sinkType = "process_kill" and
     mc.getMethod().getName() in [
       "killBackgroundProcesses", "killAllBackgroundProcesses",
       "killUid", "killApplicationProcess", "forceStopPackage"
     ])
    or
    // user_switch
    (sinkType = "user_switch" and
     mc.getMethod().getName() in [
       "switchUser", "stopUser", "unlockUser"
     ])
    or
    // broadcast_as_user
    (sinkType = "broadcast_as_user" and
     mc.getMethod().getName() in [
       "sendBroadcastAsUser", "sendOrderedBroadcastAsUser",
       "sendStickyBroadcastAsUser"
     ])
  )
}

/**
 * Holds if `e` is a control_transfer catalog row of the given type.
 * Production: match on (file, line) from the data extension.
 * Validation: a wildcard tuple (file="*", lineno=0) for a given
 * sinkType activates AST-shape fallback for that type.
 */
predicate isControlTransferCatalogRow(Expr e, string sinkType) {
  exists(string f, int ln |
    controlTransferSink(f, ln, sinkType, _, _, _) and
    e.getFile().getRelativePath() = f and
    e.getLocation().getStartLine() = ln
  )
  or
  (controlTransferSink("*", 0, sinkType, _, _, _) and
   isControlTransferSinkByShape(e, sinkType))
}

/**
 * Any control_transfer catalog row, regardless of type. Convenience
 * for CT1 which doesn't care which kind of transfer the sink is.
 */
predicate isAnyControlTransferCatalogRow(Expr e) {
  exists(string st | isControlTransferCatalogRow(e, st))
}

/**
 * Holds if `m` is the enclosing method of a control_transfer catalog
 * row. Used by CT1 as the `sinkMethod` argument to call-graph
 * reachability.
 */
predicate enclosesControlTransferSink(Method m) {
  exists(Expr e |
    isAnyControlTransferCatalogRow(e) and
    e.getEnclosingCallable() = m
  )
}
