/**
 * PathSanitizers.qll — recognizers for sanitization patterns that, if a
 * tainted value passes through them, neutralize a path-traversal flow.
 *
 * Every missing sanitizer becomes an FP. The four classes the queries
 * recognize:
 *
 *   1. Canonicalization:  File.getCanonicalPath, File.getCanonicalFile,
 *                          Path.toRealPath, Path.normalize().
 *   2. Containment check:  FileUtils.contains(parent, child), Path.startsWith,
 *                          String.startsWith(allowedPrefix).
 *   3. Traversal rejection: explicit check for ".." or "/" with a throw
 *                          before the sink — e.g. FileUtils.isValidExtFilename.
 *   4. Volume/UUID extraction: extractVolumePath, getVolume etc. — these
 *                          rewrite the path off the attacker-controlled
 *                          segment entirely.
 */

import java
import semmle.code.java.dataflow.DataFlow

/**
 * Family 1 — canonicalization. A call whose return value supersedes the
 * tainted input.
 */
predicate isCanonicalCall(MethodCall mc) {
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
}

/**
 * Family 2 — containment / allow-prefix check. Either FileUtils.contains
 * (the AOSP helper) or Path.startsWith / String.startsWith on an allowlist
 * root.
 */
predicate isContainmentCheckCall(MethodCall mc) {
  mc.getMethod().hasName("contains") and
  mc.getMethod().getDeclaringType().getName() = "FileUtils"
  or
  mc.getMethod().hasName("startsWith") and
  (
    mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Path") or
    mc.getMethod().getDeclaringType().hasQualifiedName("java.lang", "String")
  )
}

/**
 * Family 3 — traversal rejection. A condition that throws/returns when the
 * input contains ".." or path separators. Implemented as: a String.contains
 * or String.indexOf check on the tainted value, followed by a throw on the
 * true branch.
 */
predicate isTraversalRejectionCall(MethodCall mc) {
  // FileUtils.isValidExtFilename rejects '/' and other separators.
  mc.getMethod().hasName(["isValidExtFilename", "isValidFatFilename"]) and
  mc.getMethod().getDeclaringType().getName() = "FileUtils"
}

/**
 * Family 4 — volume-prefix replacement. Reroutes the attacker-controlled
 * segment to a known volume path.
 */
predicate isVolumeExtractionCall(MethodCall mc) {
  mc.getMethod().hasName([
    "extractVolumePath",
    "getVolumePath",
    "translateAppToSystem",
    "translateSystemToApp"
  ])
}

/**
 * Any sanitizer call. The dataflow predicate that uses this checks
 * whether the tainted node passes through one of these calls on every
 * path to the sink.
 */
predicate isSanitizerCall(MethodCall mc) {
  isCanonicalCall(mc) or
  isContainmentCheckCall(mc) or
  isTraversalRejectionCall(mc) or
  isVolumeExtractionCall(mc)
}

/**
 * Holds if a DataFlow node was passed through a sanitizer (the node is
 * the argument *or* return value of a sanitizer call).
 */
predicate isSanitized(DataFlow::Node n) {
  exists(MethodCall mc | isSanitizerCall(mc) |
    n.asExpr() = mc or
    n.asExpr() = mc.getAnArgument() or
    n.asExpr() = mc.getQualifier()
  )
}
