import android.os.Binder;

/**
 * CVE-2023-21266 idiom — composite OR gate:
 *   checkPermission(FORCE_STOP_PACKAGES, pid, uid) == GRANTED
 *   || UserHandle.isCore(callingUid)
 *   || proc.info.isSystemApp()
 *   || appId == callingAppId
 * gating the sink.
 *
 * Expected: isCallerIdentityConsumed = TRUE
 *   - Branch (a) fires: checkPermission dominates sink.
 *   - Branch (d) fires: isCore (named caller predicate) dominates sink.
 */
public class Idiom4_CompositeOrGate {
    void killBackgroundProcesses(String packageName, int userId) {
        final int callingUid = Binder.getCallingUid();
        final int callingPid = Binder.getCallingPid();
        boolean hasKillAllPermission =
                checkPermission("FORCE_STOP_PACKAGES", callingPid, callingUid) == 0
                || UserHandle.isCore(callingUid)
                || isSystemApp(callingUid);
        if (!hasKillAllPermission) {
            return;
        }
        Sinks.killBackgroundProcesses(packageName, userId);
    }

    int checkPermission(String perm, int pid, int uid) { return 0; }

    boolean isSystemApp(int uid) { return false; }

    static class UserHandle {
        static boolean isCore(int uid) { return false; }
    }
}
