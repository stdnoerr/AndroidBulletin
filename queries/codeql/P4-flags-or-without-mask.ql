/**
 * @name Caller-controlled bitfield ORed without prior sanitisation mask
 * @description A `|=` assignment writes to a field on a parameter (e.g.
 *              `params.installFlags |= SYSTEM_FLAG`) without a preceding
 *              `&=` mask that strips caller-controllable bits. Allows a
 *              caller to pre-populate restricted bits and have them
 *              survive into the privileged code path. Recurring
 *              PackageManager pattern (CVE-2026-0023, etc.).
 * @kind problem
 * @id absp/flags-or-without-mask
 * @problem.severity warning
 * @security-severity 6.5
 * @tags security
 *       plan-id/P4
 *       source/corpus
 *       source-bucket/Framework-PackageManager
 *       broadened-from-exemplar/CVE-2026-0023
 */

import java

/**
 * `obj.field` where `obj` is a (transitively) parameter of the enclosing
 * method — i.e. the field is on caller-supplied state.
 */
predicate fieldOnParameterObject(FieldAccess fa, Parameter p, Method enclosing) {
  fa.getEnclosingCallable() = enclosing and
  enclosing = p.getCallable() and
  (
    // Direct: param.field
    fa.getQualifier() = p.getAnAccess()
    or
    // Two-level: param.x.field
    exists(FieldAccess inner |
      fa.getQualifier() = inner and
      inner.getQualifier() = p.getAnAccess()
    )
  )
}

/** A bitwise-OR-assign on a numeric field. */
class FlagOrAssign extends AssignOrExpr {
  FlagOrAssign() {
    this.getDest() instanceof FieldAccess and
    this.getDest().getType() instanceof IntegralType
  }

  FieldAccess getDestField() { result = this.getDest() }
}

/** A bitwise-AND-assign on a numeric field — the sanitisation operation. */
class FlagAndAssign extends AssignAndExpr {
  FlagAndAssign() {
    this.getDest() instanceof FieldAccess and
    this.getDest().getType() instanceof IntegralType
  }

  FieldAccess getDestField() { result = this.getDest() }
}

from FlagOrAssign orOp, FieldAccess fa, Parameter p, Method enclosing
where
  fa = orOp.getDestField() and
  enclosing = orOp.getEnclosingCallable() and
  fieldOnParameterObject(fa, p, enclosing) and
  enclosing.fromSource() and
  // No `param.field &= MASK` in the same method
  not exists(FlagAndAssign andOp, FieldAccess maskFa |
    maskFa = andOp.getDestField() and
    andOp.getEnclosingCallable() = enclosing and
    maskFa.getField() = fa.getField() and
    fieldOnParameterObject(maskFa, p, enclosing)
  ) and
  // Skip cases where the value being OR'd is itself caller-controlled — that's
  // covered by other queries. We want literal/constant OR where the bit is
  // SYSTEM-only (the bug class is "system bit set on caller bitmask").
  exists(orOp.getRhs().(CompileTimeConstantExpr))
select orOp,
  "Field " + fa.getField().getName() +
  " on parameter '" + p.getName() + "' has bits OR'd in (" +
  orOp.getRhs().toString() +
  ") without a preceding `&= MASK` sanitisation."
