import android.os.Binder;

/**
 * CVE-2025-0097 idiom — owner-uid equality check before transfer.
 *   final int callingUid = Binder.getCallingUid();
 *   if (callingUid != owner) throw new SecurityException(...);
 *   Sinks.transferToHost(callingUid, token);
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (b) fires: equality test dominates sink.
 *   - Branch (c) also fires: callingUid is passed as sink argument.
 */
public class Idiom1_OwnerUidEquality {
    int ownerUid;

    void transferTouchGesture(Object token) {
        final int callingUid = Binder.getCallingUid();
        if (callingUid != ownerUid) {
            throw new SecurityException("not owner");
        }
        Sinks.transferToHost(callingUid, token);
    }
}
