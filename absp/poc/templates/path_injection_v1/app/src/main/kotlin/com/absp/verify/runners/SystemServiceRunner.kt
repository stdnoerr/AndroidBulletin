package com.absp.verify.runners

import android.content.Context
import android.content.pm.Checksum
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import com.absp.verify.CallOutcome
import com.absp.verify.CandidateSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Drives a `SystemService` sink. `sink.service_class` names the public
 * Android system service we should reach for; `sink.method` is the API on it.
 *
 * Most services have wildly different APIs, so most paths here are
 * special-cased rather than reflection-driven. The F1 path
 * (PackageInstaller.requestChecksums) is the working reference; new sites
 * get a `when` arm added at PoC-generation time.
 */
class SystemServiceRunner(private val ctx: Context) {
    fun run(spec: CandidateSpec): CallOutcome {
        return when (spec.sink.serviceClass) {
            "android.content.pm.PackageInstaller" -> driveInstaller(spec)
            else -> CallOutcome(null,
                UnsupportedOperationException("SystemService ${spec.sink.serviceClass}/${spec.sink.method} not implemented"),
                emptyMap())
        }
    }

    /** F1 reference path: create a session, call requestChecksums(name=payload). */
    private fun driveInstaller(spec: CandidateSpec): CallOutcome {
        if (spec.sink.method != "requestChecksums") {
            return CallOutcome(null,
                UnsupportedOperationException("PackageInstaller.${spec.sink.method} not implemented"),
                emptyMap())
        }
        val pi = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        val sid = pi.createSession(params)
        try {
            pi.openSession(sid).use { s ->
                val latch = CountDownLatch(1)
                val received = ArrayList<Pair<Int, String>>()  // (type, hex)
                var caught: Throwable? = null
                try {
                    s.requestChecksums(
                        spec.payload.value,
                        Checksum.TYPE_PARTIAL_MERKLE_ROOT_1M_SHA256
                            or Checksum.TYPE_WHOLE_SHA256
                            or Checksum.TYPE_WHOLE_MD5,
                        PackageManager.TRUST_NONE,
                        { it.run() }
                    ) { checksums ->
                        for (c in checksums) {
                            received.add(c.type to c.value.joinToString("") { b -> "%02x".format(b) })
                        }
                        latch.countDown()
                    }
                } catch (t: Throwable) {
                    caught = t
                    latch.countDown()
                }
                latch.await(5, TimeUnit.SECONDS)
                return CallOutcome(
                    returnValue = if (received.isEmpty()) null else received.toList(),
                    throwable = caught,
                    details = mapOf(
                        "n_checksums" to received.size,
                        "sample_hex" to received.firstOrNull()?.second,
                        "payload" to spec.payload.value,
                    ),
                )
            }
        } finally {
            try { pi.abandonSession(sid) } catch (_: Throwable) { /* best-effort */ }
        }
    }
}
