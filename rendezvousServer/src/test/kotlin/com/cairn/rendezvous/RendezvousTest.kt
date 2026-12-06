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
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RendezvousTest {

    @Test
    fun `POST peers returns 200 and token`() = testApplication {
        application { module() }
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson("aabbccdd00112233445566778899aabb", System.currentTimeMillis()))
        }
        assertEquals(HttpStatusCode.OK, response.status)
        val token = tokenFrom(response.bodyAsText())
        assertEquals(64, token.length)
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
        val meshId = "aabbccdd00112233445566778899aabb"
        val ts = System.currentTimeMillis()
        val token = register(meshId, ts, """["10.0.0.1:5555","[fd00::1]:5555"]""")
        val body = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }.bodyAsText()
        assertTrue(body.contains(meshId))
        assertTrue(body.contains("10.0.0.1:5555"))
        assertTrue(body.contains("[fd00::1]:5555"))
    }

    @Test
    fun `POST strips WAN addresses`() = testApplication {
        application { module() }
        val meshId = "feedface00112233445566778899aabb"
        val token = register(meshId, System.currentTimeMillis(), """["1.2.3.4:5555","10.1.2.3:7788"]""")
        val body = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }.bodyAsText()
        assertTrue(body.contains("10.1.2.3:7788"))
        assertFalse(body.contains("1.2.3.4:5555"))
    }

    @Test
    fun `client stale ts does not expire peer`() = testApplication {
        application { module() }
        val meshId = "deadbeef00112233445566778899aabb"
        val staleTs = System.currentTimeMillis() - PeerStore.TTL_MS - 1_000
        val token = register(meshId, staleTs, """["10.0.0.1:5555"]""")
        val body = client.get("/peers") {
            header(HttpHeaders.Authorization, "Bearer $token")
        }.bodyAsText()
        assertTrue(body.contains(meshId))
    }

    @Test
    fun `server prune expires after TTL`() {
        val store = PeerStore()
        val meshId = "deadbeef00112233445566778899aabb"
        val token = store.tryRegister(
            PeerRecord(meshId = meshId, addresses = listOf("10.0.0.1:5555"), ts = 1L),
        )
        requireNotNull(token)
        assertEquals(1, store.size())
        store.prune(System.currentTimeMillis() + PeerStore.TTL_MS + 1_000)
        assertEquals(0, store.size())
        assertFalse(store.tokenValid(token))
    }

    @Test
    fun `POST rate limit returns 429 on second rapid call`() = testApplication {
        application { module() }
        val meshId = "cafef00d00112233445566778899aabb"
        val ts = System.currentTimeMillis()
        val first = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts, """["10.0.0.1:5555"]"""))
        }
        val second = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts + 1, """["10.0.0.1:5555"]"""))
        }
        assertEquals(HttpStatusCode.OK, first.status)
        assertEquals(HttpStatusCode.TooManyRequests, second.status)
    }

    @Test
    fun `GET rate limit returns 429 after 10 requests per token per minute`() = testApplication {
        application { module() }
        val token = register("0123456789abcdef0123456789abcdef", System.currentTimeMillis(), """["192.168.0.1:1"]""")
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
        client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson("0123456789abcdef0123456789abcdef", System.currentTimeMillis(), """["10.0.0.1:1"]"""))
        }
        val body = client.get("/health").bodyAsText()
        assertTrue(body.contains("\"status\":\"ok\""))
        assertTrue(body.contains("\"peerCount\":1"))
    }

    private suspend fun io.ktor.server.testing.ApplicationTestBuilder.register(
        meshId: String,
        ts: Long,
        addressesJson: String,
    ): String {
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts, addressesJson))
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

    private fun peerJson(meshId: String, ts: Long, addressesJson: String = """["10.0.0.1:5555"]"""): String =
        """{"meshId":"$meshId","addresses":$addressesJson,"ts":$ts}"""
}
