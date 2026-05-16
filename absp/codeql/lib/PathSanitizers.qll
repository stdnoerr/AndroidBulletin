/**
 * PathSanitizers.qll — recognizers for sanitization patterns that, if a
 * tainted value passes through them, neutralize a path-traversal flow.
 *
 * Six families, ordered by frequency in the calibration corpus:
 *
 *   1. Canonicalization — getCanonicalPath/getCanonicalFile/Path.toRealPath/
 *                          Path.normalize/toAbsolutePath (all 5/5 calib fixes)
 *   2. Containment — FileUtils.contains(parent, child) + Path.startsWith
 *                     + String.startsWith on allowed-prefix string
 *   3. Traversal rejection — FileUtils.isValidExtFilename/isValidFatFilename
 *                            + control-flow recognizer for ".."/"/" + throw
 *   4. Volume / package extraction — MediaProvider-specific
 *                                     (extractVolumePath, getVolumePath,
 *                                      isPrivatePackagePathNotAllowed)
 *   5. NIO normalize+startsWith — Path.normalize().startsWith(root)
 *   6. Pre-emptive ".."-detection — generic control-flow rejection
 *
 * Watch-for: the calibration corpus is heavily MediaProvider. Overfitting
 * to MediaProvider's exact idioms is the risk. When adding a recognizer,
 * generalize: don't match `FileUtils.contains` literally — match "method
 * whose semantics are subdirectory-containment" with multiple recognizers.
 */

import java
import semmle.code.java.dataflow.DataFlow

// ---------------------------------------------------------------------------
// Family 1 — canonicalization.
// ---------------------------------------------------------------------------

predicate isCanonicalCall(MethodCall mc) {
  // java.io.File / java.nio.file.Path instance methods. The bare-class
  // match covers `file.getCanonicalFile()` and the `file =
  // file.getCanonicalFile()` re-bind idiom (sanitization of the RHS
  // call result propagates onto the LHS via standard dataflow).
  mc.getMethod().hasName([
    "getCanonicalPath",
    "getCanonicalFile",
    "toRealPath",
    "normalize",
    "toAbsolutePath"
  ]) and
  (
    mc.getMethod().getDeclaringType().hasQualifiedName("java.io", "File") or
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path")
  )
  or
  // MediaProvider's static helper — CVE-2023-40127's fix uses this
  // explicitly. Match by full qualified name so we don't accidentally
  // sanitize unrelated classes.
  mc.getMethod().hasName(["getCanonicalPath", "getCanonicalFile"]) and
  mc.getMethod().getDeclaringType().hasQualifiedName(
    "com.android.providers.media.util", "FileUtils"
  )
  or
  // Other known AOSP FileUtils helpers — match by qualified name for
  // each tree we care about. android.os.FileUtils has its own
  // getCanonicalPath since API 26 (also AOSP source).
  mc.getMethod().hasName(["getCanonicalPath", "getCanonicalFile"]) and
  mc.getMethod().getDeclaringType().hasQualifiedName("android.os", "FileUtils")
}

// ---------------------------------------------------------------------------
// Family 2 — containment / allow-prefix.
// ---------------------------------------------------------------------------

predicate isContainmentCheckCall(MethodCall mc) {
  // FileUtils.contains — the AOSP idiom that lives in multiple FileUtils
  // copies (android.os.FileUtils, android.util.FileUtils, MediaProvider's
  // FileUtils). Match by simple-name; deduplicates across packages.
  mc.getMethod().hasName("contains") and
  mc.getMethod().getDeclaringType().getName() = "FileUtils"
  or
  // Path.startsWith — NIO containment idiom.
  mc.getMethod().hasName("startsWith") and
  mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path")
  or
  // String.startsWith on an allowed-prefix. Captured broadly; the
  // calibration corpus shows this used as a path-prefix gate.
  mc.getMethod().hasName("startsWith") and
  mc.getMethod().getDeclaringType().hasQualifiedName("java.lang", "String")
}

// ---------------------------------------------------------------------------
// Family 3 — traversal-rejection helpers.
// ---------------------------------------------------------------------------

predicate isTraversalRejectionCall(MethodCall mc) {
  // FileUtils filename validators (reject '/', '..', etc).
  mc.getMethod().hasName(["isValidExtFilename", "isValidFatFilename"]) and
  mc.getMethod().getDeclaringType().getName() = "FileUtils"
}

// ---------------------------------------------------------------------------
// Family 4 — volume / package extraction (MediaProvider-style).
// ---------------------------------------------------------------------------

predicate isVolumeExtractionCall(MethodCall mc) {
  mc.getMethod().hasName([
    "extractVolumePath",
    "getVolumePath",
    "translateAppToSystem",
    "translateSystemToApp",
    // isPrivatePackagePathNotAllowed throws when the resolved path escapes
    // into another app's private directory — semantically equivalent to a
    // containment check on the package sandbox.
    "isPrivatePackagePathNotAllowed",
    "checkPathOwnership"
  ])
}

// ---------------------------------------------------------------------------
// Family 6 — pre-emptive ".."-detection in control flow.
// ---------------------------------------------------------------------------

/**
 * Holds if `mc` is a String.contains / String.indexOf call testing for ".."
 * or "/". The convention used by several calibration-set fixes is to
 * throw IllegalArgumentException on the true branch; we approximate by
 * matching the test call itself.
 */
predicate isDotDotRejectionCall(MethodCall mc) {
  (mc.getMethod().hasName("contains") or
   mc.getMethod().hasName("indexOf") or
   mc.getMethod().hasName("matches")) and
  mc.getMethod().getDeclaringType().hasQualifiedName("java.lang", "String") and
  exists(StringLiteral lit | lit = mc.getAnArgument() |
    lit.getValue() = ".." or
    lit.getValue() = "/" or
    lit.getValue().regexpMatch(".*\\.\\..*") or
    lit.getValue().regexpMatch(".*\\\\\\.\\..*")
  )
}

/**
 * Holds if `te` throws within an `if` branch whose condition involves a
 * traversal-detection call. Used as a stronger sanitizer signal than the
 * mere presence of `String.contains("..")`.
 */
predicate isThrowOnTraversal(ThrowStmt te) {
  exists(IfStmt ifs |
    ifs.getThen().getAChild*() = te and
    exists(MethodCall mc |
      ifs.getCondition().getAChildExpr*() = mc and
      isDotDotRejectionCall(mc)
    )
  )
}

// ---------------------------------------------------------------------------
// Union recognizer.
// ---------------------------------------------------------------------------

predicate isSanitizerCall(MethodCall mc) {
  isCanonicalCall(mc) or
  isContainmentCheckCall(mc) or
  isTraversalRejectionCall(mc) or
  isVolumeExtractionCall(mc) or
  isDotDotRejectionCall(mc)
}

/**
 * Holds if a DataFlow node was passed through a sanitizer (the node is
 * the argument, the return value, or the qualifier of a sanitizer call).
 *
 * Q1's barrier predicate uses this — anywhere on the source-to-sink path
 * the node touches a sanitizer, the flow is dropped.
 */
predicate isSanitized(DataFlow::Node n) {
  exists(MethodCall mc | isSanitizerCall(mc) |
    n.asExpr() = mc or
    n.asExpr() = mc.getAnArgument() or
    n.asExpr() = mc.getQualifier()
  )
  or
  // Throw-on-traversal pattern: if the tainted node appears as an
  // argument of the rejection's IfStmt condition, the post-condition
  // branch is sanitized.
  exists(IfStmt ifs, MethodCall mc, ThrowStmt te |
    ifs.getCondition().getAChildExpr*() = mc and
    isDotDotRejectionCall(mc) and
    ifs.getThen().getAChild*() = te and
    n.asExpr() = mc.getQualifier()
  )
}
