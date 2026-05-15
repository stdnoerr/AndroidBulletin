/**
 * @name Caller-supplied path/URI flows to file-open sink without canonicalisation
 * @description Structural variant: a file-opening sink (File ctor,
 *              ContentResolver.openFile*, ParcelFileDescriptor.open) takes an
 *              argument that is either an Intent extra getter (getStringExtra,
 *              getData, etc.) or a Stub-method String/Uri parameter, in a
 *              method body that contains no `getCanonicalPath()` /
 *              `Files.exists` / prefix-allowlist sanitisation. Approximates
 *              path-traversal taint without TaintTracking (broad-source taint
 *              variant did not terminate on this DB).
 * @kind problem
 * @id absp/path-traversal-caller-uri
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       external/cwe/cwe-022
 *       plan-id/E3
 *       source/external
 *       broadened-from-exemplar/CVE-2024-0044
 */

import java

predicate isFileOpenMethodCall(MethodCall mc) {
  mc.getMethod().hasName(["openFile", "openFileDescriptor", "openInputStream",
                          "openOutputStream", "openTypedAssetFileDescriptor"]) and
  mc.getMethod().getDeclaringType()
    .getASupertype*().hasQualifiedName("android.content", "ContentResolver")
  or
  mc.getMethod().hasName("get") and
  mc.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", "Paths")
}

predicate isFileOpenConstructorCall(ConstructorCall cc) {
  cc.getConstructedType().hasQualifiedName("java.io",
    ["File", "FileInputStream", "FileOutputStream", "RandomAccessFile"])
}

predicate isCallerSourceArg(Expr arg) {
  // Intent extras / data
  exists(MethodCall mc | mc = arg |
    mc.getMethod().hasName(["getStringExtra", "getCharSequenceExtra",
                            "getData", "getDataString"]) and
    mc.getMethod().getDeclaringType()
      .getASupertype*().hasQualifiedName("android.content", "Intent")
  )
  or
  // Stub-method String/Uri parameter
  exists(Method m, Parameter p |
    arg = p.getAnAccess() and
    p = m.getAParameter() and
    m.fromSource() and
    m.isPublic() and
    not m.isStatic() and
    m.getDeclaringType().getASupertype+().getName().matches("%Stub") and
    p.getType().(RefType).hasQualifiedName(["java.lang", "android.net"],
                                            ["String", "Uri"])
  )
}

predicate hasCanonicalisationCheck(Method m) {
  exists(MethodCall mc | mc.getEnclosingCallable() = m |
    mc.getMethod().hasName(["getCanonicalPath", "getCanonicalFile",
                             "toRealPath", "toAbsolutePath"])
    or
    // common allow-list helpers
    mc.getMethod().hasName(["startsWith", "isAbsolute"]) and
    mc.getQualifier().getType().(RefType).hasQualifiedName("java.lang", "String")
  )
}

from Call sink, Expr arg, Method enclosing, string sinkName
where
  (
    isFileOpenMethodCall(sink) and sinkName = sink.(MethodCall).getMethod().getName()
    or
    isFileOpenConstructorCall(sink) and sinkName = "new " + sink.(ConstructorCall).getConstructedType().getName()
  ) and
  arg = sink.getAnArgument() and
  isCallerSourceArg(arg) and
  enclosing = sink.getEnclosingCallable() and
  enclosing.fromSource() and
  not hasCanonicalisationCheck(enclosing)
select sink,
  "File-open sink " + sinkName +
  " takes caller-supplied path/URI argument without canonicalisation in enclosing method."
