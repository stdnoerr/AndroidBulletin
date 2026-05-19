/**
 * Baseline — sink called with no caller-identity capture, no perm
 * check, no named predicate, no setter, no equality. The predicate
 * must be silent on this fixture.
 *
 * Expected: isCallerIdentityConsumed = FALSE for the sink call.
 */
public class Baseline_NoGate {
    void transferTouchGesture(Object token) {
        Sinks.transferToHost(token);
    }

    void killBackgroundProcesses(String packageName, int userId) {
        Sinks.killBackgroundProcesses(packageName, userId);
    }
}
