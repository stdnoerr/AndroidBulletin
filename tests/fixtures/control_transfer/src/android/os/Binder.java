package android.os;

/**
 * Minimal stub of android.os.Binder so the fixture sources compile and
 * so CodeQL's `getDeclaringType().hasQualifiedName("android.os", "Binder")`
 * matches what ControlTransferGates.qll looks for.
 */
public class Binder {
    public static int getCallingUid() { return 0; }
    public static int getCallingPid() { return 0; }
    public static long getCallingIdentity() { return 0; }
    public static int getCallingAppId() { return 0; }
}
