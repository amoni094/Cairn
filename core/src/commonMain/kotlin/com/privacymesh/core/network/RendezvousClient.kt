package com.privacymesh.core.network

import com.privacymesh.core.routing.BearerType
import com.privacymesh.core.routing.RoutingTable
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.parameter
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders

/**
 * HTTP client for the public rendezvous peer list. meshIds are pseudonymous.
 * GET /peers requires a bearer token issued on POST.
 */
class RendezvousClient(
    private val serverUrl: String,
    private val httpClient: HttpClient,
) {
    @Volatile
    private var fetchToken: String? = null

    suspend fun register(meshId: String, addresses: List<String>) {
        val ts = System.currentTimeMillis()
        val filtered = Rfc1918Addresses.filter(addresses)
        val body = httpClient.post("${base()}/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(registerJson(meshId, filtered, ts))
        }.bodyAsText()
        parseTokenJson(body)?.let { fetchToken = it }
    }

    suspend fun fetchPeers(excludeMeshId: String): List<PeerRecord> {
        val token = fetchToken ?: return emptyList()
        val body = httpClient.get("${base()}/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
            parameter("exclude", excludeMeshId)
        }.bodyAsText()
        return parsePeerListJson(body)
    }

    /**
     * Refresh TTL then ingest discovered peers into [tracker].
     * Discovered records are internet-only hints — they are not mix-eligible
     * until a signed RF announce arrives.
     */
    suspend fun refreshInto(
        tracker: MixCapableTracker,
        ownMeshIdHex: String,
        addresses: List<String>,
    ) {
        register(ownMeshIdHex, addresses)
        fetchPeers(ownMeshIdHex).forEach { rec ->
            val id = RoutingTable.meshIdFromHex(rec.meshId) ?: return@forEach
            tracker.upsert(
                MixCapablePeer(
                    meshId = id,
                    mixPublicKey = ByteArray(32),
                    isMixCapable = false,
                    isInternetCapable = true,
                    interfaceIsRf = false,
                    lastSeenMs = rec.ts,
                    inboundBearer = BearerType.INTERNET_TCP,
                    isRfBearer = false,
                    signatureValid = false,
                ),
            )
        }
    }

    private fun base(): String = serverUrl.trimEnd('/')

    companion object {
        const val DEFAULT_LISTEN_PORT = 7788
        const val REFRESH_INTERVAL_MS = 5 * 60 * 1000L
    }
}

data class PeerRecord(
    val meshId: String,
    val addresses: List<String>,
    val ts: Long,
)

internal fun parseTokenJson(body: String): String? {
    val key = "\"token\""
    val idx = body.indexOf(key)
    if (idx < 0) return null
    val colon = body.indexOf(':', idx + key.length)
    if (colon < 0) return null
    val q1 = body.indexOf('"', colon + 1)
    if (q1 < 0) return null
    val q2 = body.indexOf('"', q1 + 1)
    if (q2 < 0) return null
    return body.substring(q1 + 1, q2).ifEmpty { null }
}

internal fun registerJson(meshId: String, addresses: List<String>, ts: Long): String {
    val addr = addresses.joinToString(",") { "\"${jsonEsc(it)}\"" }
    return """{"meshId":"${jsonEsc(meshId)}","addresses":[$addr],"ts":$ts}"""
}

internal fun parsePeerListJson(body: String): List<PeerRecord> {
    val start = body.indexOf('[')
    val end = body.lastIndexOf(']')
    if (start < 0 || end <= start) return emptyList()
    val array = body.substring(start + 1, end)
    val records = mutableListOf<PeerRecord>()
    var depth = 0
    val buf = StringBuilder()
    for (c in array) {
        when (c) {
            '{' -> {
                depth++
                buf.append(c)
            }
            '}' -> {
                depth--
                buf.append(c)
                if (depth == 0) {
                    parsePeerObject(buf.toString())?.let { records.add(it) }
                    buf.clear()
                }
            }
            else -> if (depth > 0) buf.append(c)
        }
    }
    return records
}

private fun parsePeerObject(obj: String): PeerRecord? {
    val meshId = stringField(obj, "meshId") ?: return null
    val ts = longField(obj, "ts") ?: return null
    val addresses = stringArrayField(obj, "addresses")
    return PeerRecord(meshId, addresses, ts)
}

private fun stringField(obj: String, name: String): String? {
    val key = "\"$name\""
    val idx = obj.indexOf(key)
    if (idx < 0) return null
    val colon = obj.indexOf(':', idx + key.length)
    if (colon < 0) return null
    val q1 = obj.indexOf('"', colon + 1)
    if (q1 < 0) return null
    val q2 = obj.indexOf('"', q1 + 1)
    if (q2 < 0) return null
    return obj.substring(q1 + 1, q2)
}

private fun longField(obj: String, name: String): Long? {
    val key = "\"$name\""
    val idx = obj.indexOf(key)
    if (idx < 0) return null
    val colon = obj.indexOf(':', idx + key.length)
    if (colon < 0) return null
    var i = colon + 1
    while (i < obj.length && obj[i].isWhitespace()) i++
    val start = i
    while (i < obj.length && (obj[i].isDigit() || obj[i] == '-')) i++
    if (start == i) return null
    return obj.substring(start, i).toLongOrNull()
}

private fun stringArrayField(obj: String, name: String): List<String> {
    val key = "\"$name\""
    val idx = obj.indexOf(key)
    if (idx < 0) return emptyList()
    val bracket = obj.indexOf('[', idx + key.length)
    if (bracket < 0) return emptyList()
    val out = mutableListOf<String>()
    val buf = StringBuilder()
    var inString = false
    var i = bracket + 1
    while (i < obj.length) {
        val c = obj[i]
        when {
            c == '"' -> {
                if (inString) {
                    out += buf.toString()
                    buf.clear()
                    inString = false
                } else {
                    inString = true
                }
            }
            inString -> buf.append(c)
            c == ']' -> break
        }
        i++
    }
    return out
}

private fun jsonEsc(s: String): String =
    s.replace("\\", "\\\\").replace("\"", "\\\"")
