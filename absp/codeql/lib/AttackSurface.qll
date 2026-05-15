/**
 * AttackSurface.qll — recognizers for the two exposed-class kinds the
 * sink catalog filters on: AIDL binder Stubs and ContentProvider subclasses.
 *
 * Keep this aligned with absp/sinks/sweep.py::_is_exposed_context — the
 * catalog already enforces this filter, so the CodeQL queries shouldn't
 * widen the scope.
 */

import java

/**
 * Holds if `t` is a (possibly indirect) subclass of an AIDL-generated
 * `*.Stub` class. Aligned with the sweep's check `tail in ("Stub",)`.
 *
 * The AIDL-generated Stub is always a static inner class of the interface,
 * named exactly "Stub". We match on simple name + supertype chain.
 */
predicate extendsAidlStub(RefType t) {
  exists(RefType s |
    s = t.getASupertype+() and
    s.getName() = "Stub" and
    // AIDL Stub classes are static inner types — their enclosing type is
    // the AIDL interface itself (named `I<Service>`). This rules out
    // unrelated classes that happen to be called Stub.
    s.(NestedType).getEnclosingType().getName().regexpMatch("I[A-Z][A-Za-z0-9_]*")
  )
}

/**
 * Holds if `t` is a subclass of `android.content.ContentProvider`.
 */
predicate extendsContentProvider(RefType t) {
  t.getASupertype+().hasQualifiedName("android.content", "ContentProvider")
}

/**
 * Holds if `t` is an exposed class — either an AIDL Stub or ContentProvider
 * subclass. Mirrors the sweep's _is_exposed_context.
 */
predicate isExposed(RefType t) {
  extendsAidlStub(t) or
  extendsContentProvider(t)
}

/**
 * Holds if `m` is a method declared on an exposed class. Excludes abstract
 * methods and methods inherited from the supertype without an override.
 */
predicate isMethodOnExposedClass(Method m) {
  isExposed(m.getDeclaringType()) and
  m.fromSource() and
  not m.isAbstract() and
  exists(m.getBody())
}

/**
 * Holds if `p` is a parameter of a method on an exposed class. This is the
 * canonical source-set for Q1, Q2, Q4, Q5, Q6.
 */
predicate isExposedMethodParameter(Parameter p) {
  isMethodOnExposedClass(p.getCallable())
}

/**
 * Holds if `m` is an override of one of the ContentProvider open methods.
 * Used as Q3's source predicate.
 */
predicate isContentProviderOpenOverride(Method m) {
  extendsContentProvider(m.getDeclaringType()) and
  m.hasName(["openFile", "openAssetFile", "openTypedAssetFile"]) and
  m.fromSource() and
  not m.isAbstract() and
  exists(m.getBody())
}
