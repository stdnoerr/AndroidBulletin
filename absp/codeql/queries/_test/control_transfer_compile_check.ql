/**
 * Throwaway query to type-check ControlTransferGates.qll at compile time.
 * Not registered in QUERY_IDS — exists purely so `codeql query compile`
 * has something to chew on. Safe to delete once CT1 ships.
 *
 * @kind problem
 * @id absp/_compile_check
 * @problem.severity warning
 * @tags absp/compile-check
 */
import java
import lib.ControlTransferGates

from Method m, MethodCall sink
where isCallerIdentityConsumed(m, sink)
select sink, "compile-check: gate fired in " + m.getName()
