import android.os.Binder;

/**
 * CVE-2025-48627 idiom — uid-capture + propagate-to-builder-setter.
 *   final int origCallingUid = Binder.getCallingUid();
 *   final int origCallingPid = Binder.getCallingPid();
 *   builder.setRealCallingPid(origCallingPid);
 *   builder.setRealCallingUid(origCallingUid);
 *   Sinks.startNextMatchingActivity(...);
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (e) fires: setRealCallingUid/setRealCallingPid take captured
 *     Binder.getCallingUid()/getCallingPid().
 *
 * Note: no perm check added by the fix; the gate IS the propagation.
 */
public class Idiom3_BuilderSetter {

    void startNextMatchingActivity(Object intent) {
        final int origCallingUid = Binder.getCallingUid();
        final int origCallingPid = Binder.getCallingPid();
        Sinks.setRealCallingPid(origCallingPid);
        Sinks.setRealCallingUid(origCallingUid);
        Sinks.startNextMatchingActivity(intent);
    }
}
