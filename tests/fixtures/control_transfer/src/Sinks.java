/**
 * Synthetic control_transfer sink stubs. The CT1 query targets these
 * names via the catalog; for the gate-predicate unit test we don't run
 * CT1, we just check that `isCallerIdentityConsumed` fires for the
 * gated idioms when called with these as the sink method.
 */
public class Sinks {
    public static void transferToHost(int callingUid, Object token) {}
    public static void transferToHost(Object token) {}
    public static void injectInputEvent(Object event) {}
    public static void startNextMatchingActivity(Object intent) {}
    public static void killBackgroundProcesses(String packageName, int userId) {}
    public static void setRealCallingUid(int uid) {}
    public static void setRealCallingPid(int pid) {}
    public static void send(Object obj, int code, Object intent, int flags) {}
    // PR 4.6.2 — ActivityStarter Builder origin (`obtainStarter(...)`)
    // and PendingIntentRecord dispatch-time flag apply
    // (`addFlags($X.getPendingIntentLaunchFlags())`).
    public static Object obtainStarter(Object intent, String reason) { return null; }
}

class IntentStub {
    public IntentStub addFlags(int flags) { return this; }
}

class OptionsBundle {
    public int getPendingIntentLaunchFlags() { return 0; }
}
