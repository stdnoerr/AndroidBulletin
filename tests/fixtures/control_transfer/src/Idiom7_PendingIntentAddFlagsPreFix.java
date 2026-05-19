/**
 * PR 4.6.2 — CVE-2023-20918 PRE-fix shape. The dispatch-time flag
 * apply is unconditional — no caller-identity check.
 *
 *   finalIntent.addFlags(opts.getPendingIntentLaunchFlags());
 *
 * Expected: isCallerIdentityConsumed = FALSE — no gate idiom present.
 * Catalog sink (`addFlags(...)` with `.getPendingIntentLaunchFlags()`
 * arg) is matched; CT1 verdict for this method = UNGATED.
 */
public class Idiom7_PendingIntentAddFlagsPreFix {
    void send(IntentStub finalIntent, OptionsBundle opts) {
        finalIntent.addFlags(opts.getPendingIntentLaunchFlags());
    }
}
