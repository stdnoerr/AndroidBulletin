/**
 * @name Credential-encrypted storage access without isUserUnlocked check
 * @description Direct-Boot-era footgun: code accesses a per-user
 *              credential-encrypted (CE) directory or runs a CE-only API
 *              without first checking `UserManager.isUserUnlocked()` for the
 *              target user. Pre-unlock the CE directory is unmounted; reads
 *              return empty/null and the system can mistake an empty result
 *              for "no data" — leading to silent data drop, bypass, or worse.
 *              Post-Android 7 invariant. R2 external pattern.
 * @kind problem
 * @id absp/isuserunlocked-missing
 * @problem.severity warning
 * @security-severity 6.0
 * @tags security
 *       plan-id/E5
 *       source/external
 *       broadened-from-exemplar/Android-DirectBoot-docs
 */

import java

class CeStorageSink extends MethodCall {
  CeStorageSink() {
    // Per-user CE directory accessors
    this.getMethod().hasName([
      "getDataSystemCeDirectory", "getCredentialEncryptedDataDir",
      "getDeUserSystemDirectory",  // included for cross-check
      "getCeDataInode"
    ])
    or
    // Common file ops on the CE root
    exists(FieldRead fr |
      this.getMethod().hasName(["resolveStartTrampoline", "openFile",
                                "openInputStream", "openOutputStream"]) and
      this.getQualifier() = fr and
      fr.getField().getName().regexpMatch("(?i).*(ce|credentialEncrypted).*")
    )
  }
}

predicate hasUserUnlockedGuard(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().hasName(["isUserUnlocked", "isUserUnlockingOrUnlocked",
                             "isUserKeyUnlocked"])
    or
    mc.getMethod().hasName("checkUserKeyUnlocked")
  )
}

from CeStorageSink sink, Method enclosing
where
  enclosing = sink.getEnclosingCallable() and
  enclosing.fromSource() and
  enclosing.getDeclaringType().getQualifiedName().matches("com.android.server.%") and
  not hasUserUnlockedGuard(enclosing)
select sink,
  "CE-storage access " + sink.getMethod().getName() +
  " without isUserUnlocked guard in enclosing method."
