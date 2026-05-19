import android.os.Binder;

/**
 * PR 4.6.2 — CVE-2025-48627 in its FAITHFUL Builder-chain shape.
 *
 *   final int origCallingUid = Binder.getCallingUid();
 *   Sinks.obtainStarter(intent, "startNextMatchingActivity");
 *   Sinks.setRealCallingUid(origCallingUid);
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (e) fires: setRealCallingUid takes the captured
 *     Binder.getCallingUid() (via the locally-bound `origCallingUid`).
 *
 * The catalog sink in this fixture is `obtainStarter` (added in PR
 * 4.6.2 to sink-activity-start-privileged); the synthetic test
 * harness asserts CT1 fires GATED for this idiom and UNGATED for the
 * pre-fix shape (see Idiom6_ActivityStarterBuilderPreFix.java).
 */
public class Idiom6_ActivityStarterBuilder {
    void startNextMatchingActivity(Object intent) {
        final int origCallingUid = Binder.getCallingUid();
        Sinks.obtainStarter(intent, "startNextMatchingActivity");
        Sinks.setRealCallingUid(origCallingUid);
    }
}
