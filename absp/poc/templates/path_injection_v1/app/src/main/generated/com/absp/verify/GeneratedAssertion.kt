package com.absp.verify

/**
 * GENERATED FILE — overwritten per-candidate by absp.poc.batch.
 *
 * The default body below is the one used by the F1 PoC: receiving any
 * non-empty checksum list back proves the path-traversal escaped stageDir
 * and system_server hashed an out-of-stageDir file.
 *
 * The generator injects the spec's `evidence.assertion` Kotlin expression
 * here, bound to `outcome: CallOutcome`. The expression has access to:
 *   - outcome.returnValue        — Any?
 *   - outcome.throwable          — Throwable?
 *   - outcome.threwClass         — String?  (FQN of the thrown class, or null)
 *   - outcome.returnedString     — String?
 *   - outcome.returnedList       — List<*>?
 *   - outcome.details            — Map<String, Any?>
 */
object GeneratedAssertion {
    @JvmStatic
    fun evaluate(outcome: CallOutcome): Boolean {
        return outcome.returnedList?.isNotEmpty() == true
    }
}
