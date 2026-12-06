package com.cairn.rendezvous

import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RendezvousTest {

    @Test
    fun `POST peers returns 200 and token`() = testApplication {
        application { module() }
        val id = TestId()
        val ts = System.currentTimeMillis()
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(listOf("10.0.0.1:5555"), ts))
        }
        assertEquals(HttpStatusCode.OK, response.status)
        val token = tokenFrom(response.bodyAsText())
        assertEquals(64, token.length)
    }

    @Test
    fun `POST unsigned peers returns 409`() = testApplication {
        application { module() }
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody("""{"meshId":"aabbccdd00112233445566778899aabb","addresses":["10.0.0.1:5555"],"ts":1}""")
        }
        assertEquals(HttpStatusCode.Conflict, response.status)
    }

    @Test
    fun `GET peers without token returns 401`() = testApplication {
        application { module() }
        val response = client.get("/peers")
        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }

    @Test
    fun `GET peers returns the posted RFC1918 peer`() = testApplication {
        application { module() }
        val id = TestId()
        val ts = System.currentTimeMillis()
        val token = register(id, ts, listOf("10.0.0.1:5555", "[fd00::1]:5555"))
        val body = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }.bodyAsText()
        assertTrue(body.contains(id.meshId))
        assertTrue(body.contains("10.0.0.1:5555"))
        assertTrue(body.contains("[fd00::1]:5555"))
    }

    @Test
    fun `POST strips WAN addresses`() = testApplication {
        application { module() }
        val id = TestId()
        val token = register(id, System.currentTimeMillis(), listOf("1.2.3.4:5555", "10.1.2.3:7788"))
        val body = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }.bodyAsText()
        assertTrue(body.contains("10.1.2.3:7788"))
        assertFalse(body.contains("1.2.3.4:5555"))
    }

    @Test
    fun `POST stale ts returns 409`() = testApplication {
        application { module() }
        val id = TestId()
        val staleTs = System.currentTimeMillis() - 120_000 - 1_000
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(listOf("10.0.0.1:5555"), staleTs))
        }
        assertEquals(HttpStatusCode.Conflict, response.status)
    }

    @Test
    fun `server prune expires after TTL`() {
        val store = PeerStore()
        val id = TestId()
        val token = store.tryRegister(
            id.record(listOf("10.0.0.1:5555"), System.currentTimeMillis()),
        )
        requireNotNull(token)
        assertEquals(1, store.size())
        store.prune(System.currentTimeMillis() + PeerStore.TTL_MS + 1_000)
        assertEquals(0, store.size())
        assertFalse(store.tokenValid(token))
    }

    @Test
    fun `tryRegister rejects unsigned record`() {
        val store = PeerStore()
        val token = store.tryRegister(
            PeerRecord(meshId = "deadbeef00112233445566778899aabb", addresses = listOf("10.0.0.1:5555"), ts = 1L),
        )
        assertNull(token)
    }

    @Test
    fun `POST rate limit returns 429 on second rapid call`() = testApplication {
        application { module() }
        val id = TestId()
        val ts = System.currentTimeMillis()
        val first = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(listOf("10.0.0.1:5555"), ts))
        }
        val second = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(listOf("10.0.0.1:5555"), ts + 1))
        }
        assertEquals(HttpStatusCode.OK, first.status)
        assertEquals(HttpStatusCode.TooManyRequests, second.status)
    }

    @Test
    fun `GET rate limit returns 429 after 10 requests per token per minute`() = testApplication {
        application { module() }
        val token = register(TestId(), System.currentTimeMillis(), listOf("192.168.0.1:1"))
        repeat(10) {
            val r = client.get("/peers") {
                header(HttpHeaders.Authorization, "Bearer $token")
            }
            assertEquals(HttpStatusCode.OK, r.status)
        }
        val limited = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }
        assertEquals(HttpStatusCode.TooManyRequests, limited.status)
    }

    @Test
    fun `GET health returns peerCount`() = testApplication {
        application { module() }
        val empty = client.get("/health").bodyAsText()
        assertTrue(empty.contains("\"status\":\"ok\""))
        assertTrue(empty.contains("\"peerCount\":0"))
        val id = TestId()
        client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(listOf("10.0.0.1:1"), System.currentTimeMillis()))
        }
        val body = client.get("/health").bodyAsText()
        assertTrue(body.contains("\"status\":\"ok\""))
        assertTrue(body.contains("\"peerCount\":1"))
    }

    private suspend fun io.ktor.server.testing.ApplicationTestBuilder.register(
        id: TestId,
        ts: Long,
        addresses: List<String>,
    ): String {
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(id.json(addresses, ts))
        }
        assertEquals(HttpStatusCode.OK, response.status)
        return tokenFrom(response.bodyAsText())
    }

    private fun tokenFrom(body: String): String {
        val key = "\"token\""
        val idx = body.indexOf(key)
        require(idx >= 0) { "no token in $body" }
        val q1 = body.indexOf('"', idx + key.length)
        val q2 = body.indexOf('"', q1 + 1)
        return body.substring(q1 + 1, q2)
    }
}

private class TestId {
    private val keyPair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val signPk: String
    val meshId: String

    init {
        val encoded = keyPair.public.encoded
        val pk = encoded.copyOfRange(encoded.size - 32, encoded.size)
        signPk = pk.toHex()
        val digest = MessageDigest.getInstance("SHA-256").digest(pk)
        meshId = digest.copyOf(16).toHex()
    }

    fun sign(addresses: List<String>, ts: Long): String {
        val message = (meshId + addresses.sorted().joinToString(",") + ts.toString())
            .toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(keyPair.private)
        signer.update(message)
        return signer.sign().toHex()
    }

    fun json(addresses: List<String>, ts: Long): String {
        val addr = addresses.joinToString(",") { "\"$it\"" }
        val sig = sign(addresses, ts)
        return """{"meshId":"$meshId","addresses":[$addr],"ts":$ts,"signPk":"$signPk","sig":"$sig"}"""
    }

    fun record(addresses: List<String>, ts: Long): PeerRecord =
        PeerRecord(
            meshId = meshId,
            addresses = addresses,
            ts = ts,
            signPk = signPk,
            sig = sign(addresses, ts),
        )
}

private fun ByteArray.toHex(): String =
    joinToString("") { b -> "%02x".format(b.toInt() and 0xff) }
