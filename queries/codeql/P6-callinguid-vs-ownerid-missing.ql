/**
 * @name Method derefs *.mOwnerUid / *.ownerUid but never compares to getCallingUid
 * @description Recurring WindowManager EoP pattern: a method handles a
 *              caller-supplied resource ID (window token, activity record,
 *              embedded surface) where the resource has an `mOwnerUid`-style
 *              field. The method touches the field but never checks
 *              `getCallingUid() == ownerUid`, allowing one app to manipulate
 *              another app's resource. Exemplar: CVE-2025-0097 added
 *              `if (callingUid != ew.mOwnerUid) throw new SecurityException`
 *              in EmbeddedWindowController.
 * @kind problem
 * @id absp/callinguid-vs-ownerid-missing
 * @problem.severity warning
 * @security-severity 7.0
 * @tags security
 *       plan-id/P6
 *       source/corpus
 *       source-bucket/Framework-WindowManager
 *       broadened-from-exemplar/CVE-2025-0097
 */

import java

/** A field access on an ownerUid-style field. */
class OwnerUidAccess extends FieldAccess {
  OwnerUidAccess() {
    this.getField().getName().regexpMatch("(?i)(m)?(owner|client|attribution|callback)?[Uu]?[Ii][Dd]") and
    this.getField().getDeclaringType().fromSource() and
    // exclude irrelevant types
    not this.getField().getName().toLowerCase() = "uuid"
  }
}

class GetCallingUidCall extends MethodCall {
  GetCallingUidCall() {
    this.getMethod().hasName("getCallingUid") and
    this.getMethod().getDeclaringType().hasQualifiedName("android.os", "Binder")
  }
}

/** Holds if there's an equality / inequality test between callingUid and the field. */
predicate hasCallingUidComparison(Method m, FieldAccess fa) {
  exists(EqualityTest eq, GetCallingUidCall gcu, FieldAccess maybeOwner |
    eq.getEnclosingCallable() = m and
    gcu.getEnclosingCallable() = m and
    maybeOwner.getEnclosingCallable() = m and
    maybeOwner.getField() = fa.getField() and
    eq.getAnOperand() = gcu and
    eq.getAnOperand() = maybeOwner
  )
  or
  // Match `callingUid != mOwnerUid` patterns where callingUid is held in a local var
  exists(LocalVariableDecl lv, EqualityTest eq, FieldAccess maybeOwner |
    lv.getEnclosingCallable() = m and
    lv.getInitializer().(MethodCall).getMethod().hasName("getCallingUid") and
    eq.getEnclosingCallable() = m and
    maybeOwner.getEnclosingCallable() = m and
    maybeOwner.getField() = fa.getField() and
    eq.getAnOperand() = lv.getAnAccess() and
    eq.getAnOperand() = maybeOwner
  )
}

from Method m, OwnerUidAccess fa, RefType decl
where
  m = fa.getEnclosingCallable() and
  m.fromSource() and
  m.isPublic() and
  not m.isStatic() and
  decl = m.getDeclaringType() and
  // Only flag in framework system_server code, not test/util
  decl.getQualifiedName().matches("com.android.server.%") and
  not exists(GetCallingUidCall gcu | gcu.getEnclosingCallable() = m |
    hasCallingUidComparison(m, fa)
  ) and
  // Prefer methods that look like Stub APIs or are public framework methods
  (
    decl.getASupertype+().getName().matches("%Stub")
    or
    m.getName().regexpMatch("(set|get|update|change|move|remove|reparent|focus|launch|relayout).*")
  )
select fa,
  "Method " + decl.getName() + "." + m.getName() +
  " accesses " + fa.getField().getName() +
  " (UID-like field) without a callingUid==ownerUid check in body."
