import android.os.Binder;

/**
 * CVE-2023-20918 idiom — named caller-identity predicate.
 *   if (mAtmInternal.isCallerRecents(Binder.getCallingUid())) {
 *       finalIntent.addFlags(opts.getPendingIntentLaunchFlags());
 *   }
 *   Sinks.send(...);
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (d) fires: isCallerRecents takes Binder.getCallingUid() as
 *     argument and dominates the sink.
 */
public class Idiom5_NamedPredicate {
    AtmInternal mAtmInternal = new AtmInternal();

    void sendPendingIntent(Object ctx, int code, Object intent, int flags) {
        if (mAtmInternal.isCallerRecents(Binder.getCallingUid())) {
            // flag-override allowed for Recents
        }
        Sinks.send(ctx, code, intent, flags);
    }

    static class AtmInternal {
        boolean isCallerRecents(int uid) { return false; }
    }
}
