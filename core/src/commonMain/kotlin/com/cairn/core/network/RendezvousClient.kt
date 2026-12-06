package com.cairn.core.network

import com.cairn.core.crypto.KeyManager
import com.cairn.core.routing.BearerType
import com.cairn.core.routing.RoutingProfile
import com.cairn.core.routing.RoutingTable
import com.cairn.core.util.AppResult
import com.cairn.core.util.SecureLog
import com.cairn.core.util.wipe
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
 *
 * When Tor is up, HTTP is sent through SOCKS5 with username [TorIsolate.RENDEZVOUS]
 * so IsolateSOCKSAuth gives the rendezvous traffic its own circuit.
 * MAX_PRIVACY fail-closes (skips the call) if Tor is down.
 */
class RendezvousClient(
    private val serverUrl: String,
    private val httpClient: HttpClient,
    private val torAvailability: TorAvailability? = null,
    private val profile: RoutingProfile = RoutingProfile.BALANCED,
    private val torSocks: TorSocksConnector? = null,
    private val httpFactory: ((TorEndpoint?) -> HttpClient)? = null,
    private val keyManager: KeyManager? = null,
) {
    @Volatile
    private var fetchToken: String? = null

    suspend fun register(meshId: String, addresses: List<String>) {
        val http = httpForCall() ?: return
        val ts = System.currentTimeMillis()
        val filtered = Rfc1918Addresses.filter(addresses)
        val km = keyManager ?: return
        val signPk = when (val r = km.identityPublicKey()) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> return
        }
        val preimage = (meshId + filtered.sorted().joinToString(",") + ts.toString())
            .encodeToByteArray()
        val sig = when (val r = km.ed25519Sign(preimage)) {
            is AppResult.Success -> r.value
            is AppResult.Failure -> {
                signPk.wipe()
                return
            }
        }
        val body = try {
            http.post("${base()}/peers") {
                header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                setBody(registerJson(meshId, filtered, ts, toHex(signPk), toHex(sig)))
            }.bodyAsText()
        } finally {
            signPk.wipe()
            sig.wipe()
        }
        parseTokenJson(body)?.let { fetchToken = it }
    }

    suspend fun fetchPeers(excludeMeshId: String): List<PeerRecord> {
        val token = fetchToken ?: return emptyList()
        val http = httpForCall() ?: return emptyList()
        val body = http.get("${base()}/peers") {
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

    private suspend fun httpForCall(): HttpClient? {
        val torUp = torAvailability?.isUp() == true ||
            (torAvailability != null && torAvailability.endpoint() != null)
        if (torUp) {
            val ep = torAvailability?.endpoint()
            isolateRendezvous(ep)
            if (ep != null && httpFactory != null) return httpFactory.invoke(ep)
            if (torSocks != null) return null
            return httpClient
        }
        if (profile == RoutingProfile.MAX_PRIVACY) {
            SecureLog.d(TAG) { "MAX_PRIVACY skip rendezvous: Tor unavailable" }
            return null
        }
        return httpClient
    }

    private suspend fun isolateRendezvous(ep: TorEndpoint?) {
        val socks = torSocks ?: return
        if (ep == null) return
        val (host, port) = parseUrlHostPort(serverUrl)
        socks.connect(host, port, TorIsolate.RENDEZVOUS).onSuccess { it.close() }
    }

    private fun base(): String = serverUrl.trimEnd('/')

    companion object {
        const val DEFAULT_LISTEN_PORT = 7788
        const val REFRESH_INTERVAL_MS = 5 * 60 * 1000L
        private const val TAG = "Rendezvous"
    }
}

internal fun parseUrlHostPort(url: String): Pair<String, Int> {
    val trimmed = url.trim()
    val noScheme = trimmed.substringAfter("://", trimmed)
    val hostPort = noScheme.substringBefore('/').substringBefore('?')
    val https = trimmed.startsWith("https://", ignoreCase = true)
    if (hostPort.startsWith("[")) {
        val end = hostPort.indexOf(']')
        val host = if (end > 1) hostPort.substring(1, end) else hostPort
        val portPart = if (end >= 0 && end + 1 < hostPort.length && hostPort[end + 1] == ':') {
            hostPort.substring(end + 2).toIntOrNull()
        } else {
            null
        }
        return host to (portPart ?: if (https) 443 else 80)
    }
    val colon = hostPort.lastIndexOf(':')
    return if (colon > 0) {
        hostPort.substring(0, colon) to (hostPort.substring(colon + 1).toIntOrNull() ?: if (https) 443 else 80)
    } else {
        hostPort to if (https) 443 else 80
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

internal fun registerJson(
    meshId: String,
    addresses: List<String>,
    ts: Long,
    signPk: String,
    sig: String,
): String {
    val addr = addresses.joinToString(",") { "\"${jsonEsc(it)}\"" }
    return """{"meshId":"${jsonEsc(meshId)}","addresses":[$addr],"ts":$ts,"signPk":"${jsonEsc(signPk)}","sig":"${jsonEsc(sig)}"}"""
}

internal fun toHex(bytes: ByteArray): String =
    bytes.joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }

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
