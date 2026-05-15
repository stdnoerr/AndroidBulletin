package com.absp.verify

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import com.absp.verify.runners.BinderStubRunner
import com.absp.verify.runners.ContentProviderRunner
import com.absp.verify.runners.SystemServiceRunner
import java.io.BufferedReader

/**
 * Reads assets/candidate_spec.json, dispatches to the right runner, evaluates
 * the spec's GeneratedAssertion, and prints EVIDENCE:<bool>:<details> to logcat
 * under tag "ABSPVERIFY". A host-side ADB watcher then scrapes that line to
 * decide whether to flip the candidate's state to `verified` or `dead`.
 */
class MainActivity : Activity() {
    companion object { const val TAG = "ABSPVERIFY" }

    private lateinit var tv: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        tv = TextView(this).apply {
            text = "absp-verify running\nsee logcat -s $TAG\n\n"
            textSize = 13f
        }
        setContentView(tv)
        Thread { runVerification() }.start()
    }

    private fun log(msg: String) {
        Log.i(TAG, msg)
        runOnUiThread { tv.append(msg + "\n") }
    }

    private fun runVerification() {
        val specJson = try {
            assets.open("candidate_spec.json")
                .bufferedReader().use(BufferedReader::readText)
        } catch (t: Throwable) {
            log("EVIDENCE:false:no candidate_spec.json: ${t.message}")
            return
        }
        log("spec loaded ($specJson)")

        val spec = try {
            CandidateSpec.fromJson(specJson)
        } catch (t: Throwable) {
            log("EVIDENCE:false:spec_parse_failed: ${t.message}")
            return
        }
        log("dispatching: sink.type=${spec.sink.type} method=${spec.sink.method}")

        val outcome = try {
            when (spec.sink.type) {
                CandidateSpec.SinkType.ContentProvider -> ContentProviderRunner(this).run(spec)
                CandidateSpec.SinkType.BinderStub       -> BinderStubRunner(this).run(spec)
                CandidateSpec.SinkType.SystemService    -> SystemServiceRunner(this).run(spec)
            }
        } catch (t: Throwable) {
            log("runner threw: ${t.javaClass.name}: ${t.message}")
            CallOutcome(returnValue = null, throwable = t, details = emptyMap())
        }
        log("outcome: returnValue=${outcome.returnValue?.javaClass?.name ?: "null"} threw=${outcome.threwClass ?: "none"}")

        val verdict = try {
            GeneratedAssertion.evaluate(outcome)
        } catch (t: Throwable) {
            log("EVIDENCE:false:assertion_threw: ${t.javaClass.name}: ${t.message}")
            return
        }

        val detail = buildString {
            append("return=").append(briefValue(outcome.returnValue))
            outcome.throwable?.let { append(" exc=").append(it.javaClass.simpleName).append(":").append(it.message) }
            outcome.details.forEach { (k, v) -> append(" $k=").append(briefValue(v)) }
        }
        log("EVIDENCE:$verdict:$detail")
    }

    private fun briefValue(v: Any?): String = when (v) {
        null -> "null"
        is List<*> -> "List(${v.size})"
        is ByteArray -> "bytes(${v.size})"
        is CharSequence -> if (v.length > 80) v.substring(0, 80) + "…" else v.toString()
        else -> v.toString().take(80)
    }
}
