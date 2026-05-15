package com.absp.verify.runners

import android.content.Context
import android.content.ContentValues
import android.net.Uri
import com.absp.verify.CallOutcome
import com.absp.verify.CandidateSpec

/**
 * Drives a `ContentProvider` sink. The `sink.method` selects the operation:
 *
 *   query   →  resolver.query(uri, null, null, null, null)
 *   insert  →  resolver.insert(uri, ContentValues().also { put(param_name, value) })
 *   update  →  resolver.update(uri, ContentValues().also { put(param_name, value) }, null, null)
 *   delete  →  resolver.delete(uri, null, null)
 *   openFile → resolver.openInputStream(uri.buildUpon().appendPath(payload.value).build())
 *
 * For any other `method`, we set throwable and let the assertion decide
 * whether absence-of-call is evidence.
 */
class ContentProviderRunner(private val ctx: Context) {
    fun run(spec: CandidateSpec): CallOutcome {
        val auth = spec.sink.authority
            ?: return CallOutcome(null,
                IllegalArgumentException("ContentProvider sink lacks authority"),
                emptyMap())
        val baseUri = Uri.parse(auth)
        val resolver = ctx.contentResolver

        return when (spec.sink.method) {
            "query" -> {
                try {
                    resolver.query(baseUri, null, null, null, null)?.use { c ->
                        val rows = c.count
                        CallOutcome(rows, null, mapOf("cursor_rows" to rows))
                    } ?: CallOutcome(null, null, mapOf("cursor_rows" to -1))
                } catch (t: Throwable) {
                    CallOutcome(null, t, emptyMap())
                }
            }
            "insert" -> {
                try {
                    val cv = ContentValues().apply { put(spec.payload.paramName, spec.payload.value) }
                    val ret = resolver.insert(baseUri, cv)
                    CallOutcome(ret?.toString(), null, mapOf("inserted_uri" to ret?.toString()))
                } catch (t: Throwable) { CallOutcome(null, t, emptyMap()) }
            }
            "update" -> {
                try {
                    val cv = ContentValues().apply { put(spec.payload.paramName, spec.payload.value) }
                    val n = resolver.update(baseUri, cv, null, null)
                    CallOutcome(n, null, mapOf("rows_updated" to n))
                } catch (t: Throwable) { CallOutcome(null, t, emptyMap()) }
            }
            "delete" -> {
                try {
                    val n = resolver.delete(baseUri, null, null)
                    CallOutcome(n, null, mapOf("rows_deleted" to n))
                } catch (t: Throwable) { CallOutcome(null, t, emptyMap()) }
            }
            "openFile", "openInputStream" -> {
                try {
                    val u = baseUri.buildUpon().appendPath(spec.payload.value).build()
                    resolver.openInputStream(u)?.use { stream ->
                        val buf = ByteArray(64)
                        val n = stream.read(buf)
                        CallOutcome(n, null, mapOf("first_bytes" to buf.copyOf(maxOf(n, 0)).toString(Charsets.ISO_8859_1).take(40)))
                    } ?: CallOutcome(null, null, mapOf("opened" to false))
                } catch (t: Throwable) { CallOutcome(null, t, emptyMap()) }
            }
            else -> CallOutcome(null,
                UnsupportedOperationException("CP method ${spec.sink.method} not implemented"),
                emptyMap())
        }
    }
}
