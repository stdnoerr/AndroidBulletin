package com.absp.verify

import org.json.JSONObject

/**
 * Mirror of absp.poc.schema.PoCSpec. Parsed at runtime from
 * assets/candidate_spec.json (loaded by MainActivity).
 *
 * Validation here is light: we trust the python generator + schema to have
 * already ensured shape. Failures here log and trigger an EVIDENCE:false:...
 * outcome so the batch runner can still record a result.
 */
data class CandidateSpec(
    val sink: Sink,
    val payload: Payload,
    val evidence: Evidence,
    val targetMethod: String?,
    val rationale: String?,
    val candidateId: Int?,
) {
    data class Sink(
        val type: SinkType,
        val authority: String?,
        val binderIface: String?,
        val serviceClass: String?,
        val method: String,
    )

    data class Payload(
        val paramName: String,
        val value: String,
    )

    data class Evidence(
        val type: EvidenceType,
        val assertion: String,
    )

    enum class SinkType { ContentProvider, BinderStub, SystemService }
    enum class EvidenceType { file_read, file_write, checksum_returned, exception_class, return_value_check }

    companion object {
        fun fromJson(s: String): CandidateSpec {
            val o = JSONObject(s)
            val sinkObj = o.getJSONObject("sink")
            val payloadObj = o.getJSONObject("payload")
            val evObj = o.getJSONObject("evidence")
            return CandidateSpec(
                sink = Sink(
                    type = SinkType.valueOf(sinkObj.getString("type")),
                    authority = sinkObj.optString("authority").takeIf { it.isNotBlank() },
                    binderIface = sinkObj.optString("binder_iface").takeIf { it.isNotBlank() },
                    serviceClass = sinkObj.optString("service_class").takeIf { it.isNotBlank() },
                    method = sinkObj.getString("method"),
                ),
                payload = Payload(
                    paramName = payloadObj.getString("param_name"),
                    value = payloadObj.getString("value"),
                ),
                evidence = Evidence(
                    type = EvidenceType.valueOf(evObj.getString("type")),
                    assertion = evObj.getString("assertion"),
                ),
                targetMethod = o.optString("target_method").takeIf { it.isNotBlank() },
                rationale = o.optString("rationale").takeIf { it.isNotBlank() },
                candidateId = if (o.has("candidate_id") && !o.isNull("candidate_id"))
                                  o.getInt("candidate_id") else null,
            )
        }
    }
}

/**
 * Result handed to GeneratedAssertion.evaluate(). The runner fills in whichever
 * fields it learned: the value the sink returned, the exception it threw (if
 * any), and a string-keyed bag of free-form details (used for sub-results like
 * "files_checksummed").
 */
data class CallOutcome(
    val returnValue: Any?,
    val throwable: Throwable?,
    val details: Map<String, Any?>,
) {
    val threwClass: String? get() = throwable?.javaClass?.name
    val returnedString: String? get() = returnValue as? String
    val returnedList: List<*>? get() = returnValue as? List<*>
}
