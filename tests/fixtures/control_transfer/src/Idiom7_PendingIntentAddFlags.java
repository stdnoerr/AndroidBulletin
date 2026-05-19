import android.os.Binder;

/**
 * PR 4.6.2 — CVE-2023-20918 POST-fix shape. PendingIntentRecord.send
 * gates the dispatch-time flag-apply behind isCallerRecents(uid).
 *
 *   if (mAtmInternal.isCallerRecents(Binder.getCallingUid())) {
 *       finalIntent.addFlags(opts.getPendingIntentLaunchFlags());
 *   }
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (d) fires: isCallerRecents takes Binder.getCallingUid()
 *     as argument and dominates the sink.
 *
 * Catalog sink shape (PR 4.6.2): `addFlags(...)` with arg
 * `.getPendingIntentLaunchFlags()`. The synthetic test asserts CT1
 * fires GATED for this idiom.
 */
public class Idiom7_PendingIntentAddFlags {
    AtmInternal mAtmInternal = new AtmInternal();

    void send(IntentStub finalIntent, OptionsBundle opts) {
        if (mAtmInternal.isCallerRecents(Binder.getCallingUid())) {
            finalIntent.addFlags(opts.getPendingIntentLaunchFlags());
        }
    }

    static class AtmInternal {
        boolean isCallerRecents(int uid) { return false; }
    }
}
