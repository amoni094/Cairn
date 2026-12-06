package com.cairn.rendezvous

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory

fun main() {
    val port = System.getenv("PORT")?.toIntOrNull() ?: 8080
    embeddedServer(Netty, port = port, host = "0.0.0.0", module = Application::module)
        .start(wait = true)
}

private val log = LoggerFactory.getLogger("rendezvous")

fun Application.module(store: PeerStore = PeerStore()) {
    install(ContentNegotiation) {
        json(
            Json {
                ignoreUnknownKeys = true
                encodeDefaults = true
            },
        )
    }
    log.info("rendezvous started")
    launch {
        while (isActive) {
            delay(PeerStore.PRUNE_INTERVAL_MS)
            store.prune()
        }
    }
    launch {
        while (isActive) {
            delay(PeerStore.STATUS_LOG_INTERVAL_MS)
            log.info("peerCount=${store.size()}")
        }
    }
    routing {
        post("/peers") {
            val body = runCatching { call.receive<PeerRecord>() }.getOrNull()
            if (body == null || body.meshId.isBlank()) {
                call.respond(HttpStatusCode.BadRequest)
                return@post
            }
            if (!verifyRegistration(body)) {
                call.respond(HttpStatusCode.Conflict)
                return@post
            }
            val token = store.tryRegister(body)
            if (token == null) {
                call.respond(HttpStatusCode.TooManyRequests)
                return@post
            }
            call.respond(RegisterResponse(token = token))
        }
        get("/peers") {
            val token = bearerToken(call.request.headers[HttpHeaders.Authorization])
            if (token == null || !store.tokenValid(token)) {
                call.respond(HttpStatusCode.Unauthorized)
                return@get
            }
            if (!store.allowGet(token)) {
                call.respond(HttpStatusCode.TooManyRequests)
                return@get
            }
            store.prune()
            val exclude = call.request.queryParameters["exclude"]
            val peers = store.list(exclude)
            call.respond(PeerListResponse(peers))
        }
        get("/health") {
            store.prune()
            val count = store.size()
            call.respond(HealthResponse(status = "ok", peerCount = count))
        }
    }
}

internal fun bearerToken(header: String?): String? {
    if (header == null) return null
    val prefix = "Bearer "
    if (!header.startsWith(prefix, ignoreCase = true)) return null
    return header.substring(prefix.length).trim().ifEmpty { null }
}

class PeerStore {
    private val peers = ConcurrentHashMap<String, PeerRecord>()
    private val lastPostMs = ConcurrentHashMap<String, Long>()
    private val tokens = ConcurrentHashMap<String, TokenRecord>()
    private val getHits = ConcurrentHashMap<String, ArrayDeque<Long>>()
    private val random = SecureRandom()

    fun tryRegister(record: PeerRecord): String? {
        if (!verifyRegistration(record)) return null
        prune()
        val now = System.currentTimeMillis()
        val last = lastPostMs[record.meshId]
        if (last != null && now - last < RATE_LIMIT_MS) return null
        lastPostMs[record.meshId] = now
        val sanitized = record.copy(addresses = rfc1918Only(record.addresses), ts = now)
        peers[record.meshId] = sanitized
        prune()
        return issueToken(record.meshId, now)
    }

    fun list(excludeMeshId: String?): List<PeerRecord> {
        prune()
        return peers.values
            .asSequence()
            .filter { excludeMeshId == null || it.meshId != excludeMeshId }
            .sortedByDescending { it.ts }
            .take(MAX_RETURN)
            .toList()
    }

    fun prune(now: Long = System.currentTimeMillis()) {
        val cutoff = now - TTL_MS
        peers.entries.removeIf { it.value.ts < cutoff }
        tokens.entries.removeIf { it.value.issuedAtMs < cutoff }
        getHits.keys.removeIf { key -> !tokens.containsKey(key) }
    }

    fun size(): Int {
        prune()
        return peers.size
    }

    fun tokenValid(token: String): Boolean {
        prune()
        return tokens.containsKey(token)
    }

    fun allowGet(token: String): Boolean {
        prune()
        if (!tokens.containsKey(token)) return false
        val now = System.currentTimeMillis()
        val q = getHits.computeIfAbsent(token) { ArrayDeque() }
        synchronized(q) {
            while (q.isNotEmpty() && now - q.peekFirst() >= GET_WINDOW_MS) {
                q.removeFirst()
            }
            if (q.size >= GET_MAX_PER_WINDOW) return false
            q.addLast(now)
            return true
        }
    }

    private fun issueToken(meshId: String, now: Long): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        val token = bytes.joinToString("") { "%02x".format(it) }
        tokens[token] = TokenRecord(meshId = meshId, issuedAtMs = now)
        return token
    }

    private data class TokenRecord(val meshId: String, val issuedAtMs: Long)

    companion object {
        const val TTL_MS = 10 * 60 * 1000L
        const val RATE_LIMIT_MS = 30_000L
        const val PRUNE_INTERVAL_MS = 60_000L
        const val STATUS_LOG_INTERVAL_MS = 5 * 60 * 1000L
        const val MAX_RETURN = 50
        const val GET_MAX_PER_WINDOW = 10
        const val GET_WINDOW_MS = 60_000L
    }
}

internal fun rfc1918Only(addresses: List<String>): List<String> = addresses.filter { isRfc1918Listen(it) }

internal fun isRfc1918Listen(listen: String): Boolean {
    val host = hostOf(listen) ?: return false
    return if (':' in host) isUniqueLocalV6(host) else isRfc1918V4(host)
}

private fun hostOf(listen: String): String? {
    val s = listen.trim()
    if (s.isEmpty()) return null
    if (s.startsWith("[")) {
        val end = s.indexOf(']')
        if (end <= 1) return null
        return s.substring(1, end)
    }
    val firstColon = s.indexOf(':')
    val lastColon = s.lastIndexOf(':')
    if (firstColon >= 0 && firstColon != lastColon) return s
    return if (lastColon >= 0) s.substring(0, lastColon) else s
}

private fun isRfc1918V4(host: String): Boolean {
    val parts = host.split('.')
    if (parts.size != 4) return false
    val o = IntArray(4)
    for (i in 0..3) {
        val n = parts[i].toIntOrNull() ?: return false
        if (n !in 0..255) return false
        o[i] = n
    }
    return when {
        o[0] == 10 -> true
        o[0] == 192 && o[1] == 168 -> true
        o[0] == 172 && o[1] in 16..31 -> true
        else -> false
    }
}

private fun isUniqueLocalV6(host: String): Boolean {
    val h = host.lowercase().substringBefore('%')
    val first = if (h.startsWith("::")) {
        0
    } else {
        val hextet = h.substringBefore(':')
        if (hextet.isEmpty()) 0 else hextet.toIntOrNull(16) ?: return false
    }
    return first and 0xfe00 == 0xfc00
}

internal fun verifyRegistration(record: PeerRecord): Boolean {
    val signPk = parseHex(record.signPk) ?: return false
    val sig = parseHex(record.sig) ?: return false
    if (signPk.size != 32 || sig.size != 64) return false
    val meshBytes = parseHex(record.meshId) ?: return false
    val digest = MessageDigest.getInstance("SHA-256").digest(signPk)
    val expectedMesh = digest.copyOf(16)
    digest.fill(0)
    if (!expectedMesh.contentEquals(meshBytes)) return false
    if (kotlin.math.abs(System.currentTimeMillis() - record.ts) > 120_000) return false
    val message = (record.meshId + record.addresses.sorted().joinToString(",") + record.ts.toString())
        .toByteArray(Charsets.UTF_8)
    return ed25519Verify(signPk, sig, message)
}

private val ED25519_SPKI_PREFIX = byteArrayOf(
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
)

internal fun ed25519Verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
    if (publicKey.size != 32 || signature.size != 64) return false
    return try {
        val pub = KeyFactory.getInstance("Ed25519")
            .generatePublic(X509EncodedKeySpec(ED25519_SPKI_PREFIX + publicKey))
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(pub)
        verifier.update(message)
        verifier.verify(signature)
    } catch (_: Throwable) {
        false
    }
}

internal fun parseHex(hex: String): ByteArray? {
    val s = hex.trim()
    if (s.isEmpty() || s.length % 2 != 0) return null
    if (s.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) return null
    return ByteArray(s.length / 2) { i ->
        s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

@Serializable
data class PeerRecord(
    val meshId: String,
    val addresses: List<String> = emptyList(),
    val ts: Long,
    val signPk: String = "",
    val sig: String = "",
)

@Serializable
data class PeerListResponse(val peers: List<PeerRecord>)

@Serializable
data class HealthResponse(val status: String, val peerCount: Int)

@Serializable
data class RegisterResponse(val token: String)
