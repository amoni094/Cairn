package com.privacymesh.rendezvous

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
    fun `POST peers returns 200`() = testApplication {
        application { module() }
        val response = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson("aabbccdd00112233445566778899aabb", System.currentTimeMillis()))
        }
        assertEquals(HttpStatusCode.OK, response.status)
    }

    @Test
    fun `GET peers returns the posted peer`() = testApplication {
        application { module() }
        val meshId = "aabbccdd00112233445566778899aabb"
        val ts = System.currentTimeMillis()
        client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts))
        }
        val body = client.get("/peers").bodyAsText()
        assertTrue(body.contains(meshId))
        assertTrue(body.contains("1.2.3.4:5555"))
    }

    @Test
    fun `stale peer is pruned`() = testApplication {
        application { module() }
        val meshId = "deadbeef00112233445566778899aabb"
        val staleTs = System.currentTimeMillis() - PeerStore.TTL_MS - 1_000
        client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, staleTs))
        }
        val body = client.get("/peers").bodyAsText()
        assertFalse(body.contains(meshId))
    }

    @Test
    fun `POST rate limit returns 429 on second rapid call`() = testApplication {
        application { module() }
        val meshId = "cafef00d00112233445566778899aabb"
        val ts = System.currentTimeMillis()
        val first = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts))
        }
        val second = client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson(meshId, ts + 1))
        }
        assertEquals(HttpStatusCode.OK, first.status)
        assertEquals(HttpStatusCode.TooManyRequests, second.status)
    }

    @Test
    fun `GET health returns peerCount`() = testApplication {
        application { module() }
        val empty = client.get("/health").bodyAsText()
        assertTrue(empty.contains("\"status\":\"ok\""))
        assertTrue(empty.contains("\"peerCount\":0"))
        client.post("/peers") {
            header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
            setBody(peerJson("0123456789abcdef0123456789abcdef", System.currentTimeMillis()))
        }
        val body = client.get("/health").bodyAsText()
        assertTrue(body.contains("\"status\":\"ok\""))
        assertTrue(body.contains("\"peerCount\":1"))
    }

    private fun peerJson(meshId: String, ts: Long): String =
        """{"meshId":"$meshId","addresses":["1.2.3.4:5555","[::1]:5555"],"ts":$ts}"""
}
