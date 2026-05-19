/**
 * StateMutationSinks.qll — bridge between the PR4.5 state_mutation
 * catalog (data/sinks-state-mutation.json) and CodeQL.
 *
 * The schema mirrors `Sinks.qll`'s file_uri pattern but on a separate
 * extensible predicate (`stateMutationSink`) and a separate data
 * extension YAML. Cross-class queries don't accidentally consume each
 * other's catalogs.
 *
 * Queries import this module:
 *
 *   import lib.StateMutationSinks
 *   ...
 *   isStateMutationCatalogRow(expr, "appops_set_mode")
 */

import java

/**
 * Extensible predicate populated from extensions/sinks-state-mutation.model.yml.
 *
 * Tuple shape (matches the YAML emitted by absp.codeql.sync.write_state_mutation_yml):
 *   file        — AOSP-root-relative path
 *   lineno      — 1-based line of the sink callsite
 *   sinkType    — one of the PR4.5 state_mutation sink types
 *                 (appops_set_mode, settings_put, package_state_write,
 *                  notification_policy_write, device_policy_write,
 *                  runtime_perm_write)
 *   function    — enclosing method name (informational)
 *   trustCheck  — last classifier verdict (informational)
 *   confidence  — 'low' | 'medium' | 'high'
 */
extensible predicate stateMutationSink(
  string file, int lineno, string sinkType,
  string function, string trustCheck, string confidence
);

/**
 * AST-shape predicate for state_mutation sinks. Mirrors the semgrep
 * patterns in absp/sinks/rules-state-mutation.yml. Used by
 * `isStateMutationCatalogRow` in validation mode (wildcard tuple) where
 * pre-fix DB line numbers don't match the production catalog and a
 * shape-only fallback is the only useful signal.
 *
 * Keep this list in sync with rules-state-mutation.yml — any new rule
 * needs a corresponding shape clause here, or validation mode loses the
 * new sink type.
 */
predicate isStateMutationSinkByShape(Expr e, string sinkType) {
  exists(MethodCall mc | mc = e |
    // appops_set_mode
    (sinkType = "appops_set_mode" and
     mc.getMethod().getName() in [
       "setMode", "setUidMode", "setPackageMode",
       "setSystemAppOpMode", "setUserRestrictionForUser"
     ])
    or
    // settings_put — Settings.{Global,Secure,System}.put*
    (sinkType = "settings_put" and
     mc.getMethod().getName() in [
       "putString", "putInt", "putLong", "putFloat"
     ] and
     mc.getMethod().getDeclaringType().getName() in [
       "Global", "Secure", "System"
     ])
    or
    // package_state_write
    (sinkType = "package_state_write" and
     mc.getMethod().getName() in [
       "setApplicationEnabledSetting", "setComponentEnabledSetting",
       "setApplicationHiddenSettingAsUser",
       "installExistingPackageAsUser",
       "deletePackage", "deletePackageAsUser"
     ])
    or
    // notification_policy_write
    (sinkType = "notification_policy_write" and
     mc.getMethod().getName() in [
       "setNotificationPolicy", "setInterruptionFilter", "setZenMode",
       "addAutomaticZenRule", "updateAutomaticZenRule",
       "removeAutomaticZenRule",
       "setNotificationListenerAccessGranted",
       "setNotificationListenerAccessGrantedForUser",
       "updateNotificationChannelForPackage",
       "createNotificationChannelsForPackage"
     ])
    or
    // device_policy_write
    (sinkType = "device_policy_write" and
     mc.getMethod().getName() in [
       "setActiveAdmin", "setDeviceOwner", "setProfileOwner",
       "setApplicationRestrictions", "setLockTaskPackages",
       "addCrossProfileIntentFilter",
       "setUserRestriction", "setUserRestrictionForUser"
     ])
    or
    // runtime_perm_write
    (sinkType = "runtime_perm_write" and
     mc.getMethod().getName() in [
       "grantRuntimePermission", "revokeRuntimePermission",
       "grantPermission", "revokePermission",
       "updatePermissionFlags", "setPermissionFlags"
     ])
  )
}

/**
 * Holds if `e` is a state_mutation catalog row of the given type.
 * Production: match on (file, line) from the data extension.
 * Validation: a wildcard tuple (file="*", lineno=0) for a given sinkType
 * activates AST-shape fallback for that type, letting the queries run
 * usefully against pre-fix DBs whose line numbers don't match.
 */
predicate isStateMutationCatalogRow(Expr e, string sinkType) {
  exists(string f, int ln |
    stateMutationSink(f, ln, sinkType, _, _, _) and
    e.getFile().getRelativePath() = f and
    e.getLocation().getStartLine() = ln
  )
  or
  (stateMutationSink("*", 0, sinkType, _, _, _) and
   isStateMutationSinkByShape(e, sinkType))
}

/**
 * Any state_mutation catalog row, regardless of type. Convenience for
 * SM1 which doesn't care which kind of state was mutated.
 */
predicate isAnyStateMutationCatalogRow(Expr e) {
  exists(string st | isStateMutationCatalogRow(e, st))
}

/**
 * Holds if `m` is the enclosing method of a state_mutation catalog row.
 * Used by SM1 as the `sinkMethod` argument to call-graph reachability.
 */
predicate enclosesStateMutationSink(Method m) {
  exists(Expr e |
    isAnyStateMutationCatalogRow(e) and
    e.getEnclosingCallable() = m
  )
}
