import android.os.Binder;

/**
 * CVE-2024-0038 idiom — explicit perm enforce + named trust helper.
 *   mSecurityPolicy.enforceCallingPermission(Manifest.permission.INJECT_EVENTS, ...);
 *   throwIfCalledByNotTrustedUidLocked();
 *   Sinks.injectInputEvent(event);
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (a) fires: enforceCallingPermission dominates sink. Note
 *     the perm check doesn't reference callingUid by value — the
 *     dominance disjunct of branch (a) is what matches.
 *   - The captured `callingUid` is also used by the helper, which
 *     would fire branch (d), but branch (a) is sufficient.
 */
public class Idiom2_PermCheckPlusHelper {
    SecurityPolicy mSecurityPolicy = new SecurityPolicy();

    void injectInputEventToInputFilter(Object event) {
        int callingUid = Binder.getCallingUid();
        mSecurityPolicy.enforceCallingPermission("INJECT_EVENTS", "tag");
        throwIfCalledByNotTrustedUidLocked(callingUid);
        Sinks.injectInputEvent(event);
    }

    void throwIfCalledByNotTrustedUidLocked(int uid) {}

    static class SecurityPolicy {
        void enforceCallingPermission(String perm, String tag) {}
    }
}
