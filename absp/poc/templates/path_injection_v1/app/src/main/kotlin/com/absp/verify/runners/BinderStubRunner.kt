package com.absp.verify.runners

import android.content.Context
import com.absp.verify.CallOutcome
import com.absp.verify.CandidateSpec

/**
 * Stub for `BinderStub` sinks. These require `IFoo.Stub.asInterface(IBinder)`
 * indirection plus knowledge of the AIDL method signature, which is too
 * specialized to drive generically here. Phase 2 records the call as
 * "unsupported" so the batch runner records a build-time failure; Phase 3
 * will add per-interface adapters as we discover candidates that need them.
 */
class BinderStubRunner(private val ctx: Context) {
    fun run(spec: CandidateSpec): CallOutcome {
        return CallOutcome(
            returnValue = null,
            throwable = UnsupportedOperationException(
                "BinderStub sink (${spec.sink.binderIface}/${spec.sink.method}) not yet implemented; " +
                "Phase 3 will add adapters as PoCs land"
            ),
            details = mapOf(
                "iface" to (spec.sink.binderIface ?: ""),
                "method" to spec.sink.method,
            ),
        )
    }
}
