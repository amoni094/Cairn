package com.privacymesh.rendezvous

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
import java.util.concurrent.ConcurrentHashMap
import org.slf4j.LoggerFactory
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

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
    launch {
        while (isActive) {
            delay(PeerStore.PRUNE_INTERVAL_MS)
            store.prune()
        }
    }
    routing {
        post("/peers") {
            val body = runCatching { call.receive<PeerRecord>() }.getOrNull()
            if (body == null || body.meshId.isBlank()) {
                call.respond(HttpStatusCode.BadRequest)
                return@post
            }
            if (!store.tryRegister(body)) {
                log.info("peerCount=${store.size()}")
                call.respond(HttpStatusCode.TooManyRequests)
                return@post
            }
            log.info("peerCount=${store.size()}")
            call.respond(HttpStatusCode.OK)
        }
        get("/peers") {
            store.prune()
            val exclude = call.request.queryParameters["exclude"]
            val peers = store.list(exclude)
            log.info("peerCount=${store.size()}")
            call.respond(PeerListResponse(peers))
        }
        get("/health") {
            store.prune()
            val count = store.size()
            log.info("peerCount=$count")
            call.respond(HealthResponse(status = "ok", peerCount = count))
        }
    }
}

class PeerStore {
    private val peers = ConcurrentHashMap<String, PeerRecord>()
    private val lastPostMs = ConcurrentHashMap<String, Long>()

    fun tryRegister(record: PeerRecord): Boolean {
        prune()
        val now = System.currentTimeMillis()
        val last = lastPostMs[record.meshId]
        if (last != null && now - last < RATE_LIMIT_MS) return false
        lastPostMs[record.meshId] = now
        peers[record.meshId] = record
        prune()
        return true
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
    }

    fun size(): Int {
        prune()
        return peers.size
    }

    companion object {
        const val TTL_MS = 10 * 60 * 1000L
        const val RATE_LIMIT_MS = 30_000L
        const val PRUNE_INTERVAL_MS = 60_000L
        const val MAX_RETURN = 50
    }
}

@Serializable
data class PeerRecord(
    val meshId: String,
    val addresses: List<String> = emptyList(),
    val ts: Long,
)

@Serializable
data class PeerListResponse(val peers: List<PeerRecord>)

@Serializable
data class HealthResponse(val status: String, val peerCount: Int)
