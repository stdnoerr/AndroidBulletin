/**
 * PR 4.6.2 — CVE-2025-48627 PRE-fix shape. Same Builder chain
 * structure as Idiom6_ActivityStarterBuilder but the realCallingUid is
 * synthesized from a record field (`r.launchedFromUid`) instead of a
 * captured Binder.getCallingUid(). This is what the bug looked like.
 *
 * Expected: isCallerIdentityConsumed = FALSE
 *   - Branch (e) doesn't fire: setRealCallingUid arg is
 *     `record.launchedFromUid`, NOT a caller-identity expression per
 *     `isCallerIdentityExpr` (no Binder.get*, no caller-identity-
 *     named param/local).
 *   - No other branch fires either.
 *
 * The catalog sink (`obtainStarter`) is still present, so CT1's
 * path-graph DOES include this method as a source; verdict UNGATED.
 */
public class Idiom6_ActivityStarterBuilderPreFix {
    static class Record { int launchedFromUid; }

    void startNextMatchingActivity(Object intent, Record r) {
        Sinks.obtainStarter(intent, "startNextMatchingActivity");
        Sinks.setRealCallingUid(r.launchedFromUid);  // bug: not captured uid
    }
}
