package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue
import kotlin.test.fail

class LxmfSealedEnvelopeRoundTrip {
    @Test
    fun `seal then open recovers plaintext`() {
        val envelope = LxmfSealedEnvelope()
        val senderPriv = Curve25519.generatePrivate()
        val recipientPriv = Curve25519.generatePrivate()
        val senderPub = Curve25519.publicFromPrivate(senderPriv)
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val plaintext = "sealed lxmf body".encodeToByteArray()

        val sealed = envelope.seal(recipientPub, senderPriv, plaintext)
        assertTrue(sealed is AppResult.Success)
        val opened = envelope.open(senderPub, recipientPriv, (sealed as AppResult.Success).value)

        assertTrue(opened is AppResult.Success)
        assertContentEquals(plaintext, (opened as AppResult.Success).value)
    }

    @Test
    fun `open rejects wrong nonce size without throwing`() {
        val envelope = LxmfSealedEnvelope()
        val senderPriv = Curve25519.generatePrivate()
        val recipientPriv = Curve25519.generatePrivate()
        val senderPub = Curve25519.publicFromPrivate(senderPriv)
        val malformed = LxmfSealedEnvelope.Envelope(
            ciphertext = ByteArray(32) { 1 },
            nonce = ByteArray(8) { 2 },
        )
        val opened = try {
            envelope.open(senderPub, recipientPriv, malformed)
        } catch (t: Throwable) {
            fail("open() threw on wrong nonce size: $t")
        }
        assertTrue(opened is AppResult.Failure)
    }

    @Test
    fun `v2 seal then open recovers plaintext`() {
        val envelope = LxmfSealedEnvelope()
        val recipientPriv = Curve25519.generatePrivate()
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val plaintext = "sealed lxmf v2 body".encodeToByteArray()

        val sealed = envelope.sealV2(recipientPub, plaintext)
        assertTrue(sealed is AppResult.Success)
        val env = (sealed as AppResult.Success).value
        assertTrue(env.isV2)
        val wire = envelope.encode(env)
        assertTrue(wire[0] == 0xA2.toByte())
        val decoded = envelope.decode(wire)
        assertTrue(decoded is AppResult.Success)
        val opened = envelope.openV2(recipientPriv, (decoded as AppResult.Success).value)
        assertTrue(opened is AppResult.Success)
        assertContentEquals(plaintext, (opened as AppResult.Success).value)
    }

    @Test
    fun `v1 open still works after v2 added`() {
        val envelope = LxmfSealedEnvelope()
        val senderPriv = Curve25519.generatePrivate()
        val recipientPriv = Curve25519.generatePrivate()
        val senderPub = Curve25519.publicFromPrivate(senderPriv)
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val plaintext = "sealed lxmf body".encodeToByteArray()

        val sealed = envelope.seal(recipientPub, senderPriv, plaintext)
        assertTrue(sealed is AppResult.Success)
        val env = (sealed as AppResult.Success).value
        val wire = envelope.encode(env)
        assertTrue(wire[0] == 0xA1.toByte())
        val decoded = envelope.decode(wire)
        assertTrue(decoded is AppResult.Success)
        val opened = envelope.open(senderPub, recipientPriv, (decoded as AppResult.Success).value)
        assertTrue(opened is AppResult.Success)
        assertContentEquals(plaintext, (opened as AppResult.Success).value)
    }

    @Test
    fun `v2 open with wrong recipient fails`() {
        val envelope = LxmfSealedEnvelope()
        val recipientPriv = Curve25519.generatePrivate()
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val otherPriv = Curve25519.generatePrivate()
        val plaintext = "sealed lxmf v2 body".encodeToByteArray()
        val sealed = envelope.sealV2(recipientPub, plaintext)
        assertTrue(sealed is AppResult.Success)
        val opened = envelope.openV2(otherPriv, (sealed as AppResult.Success).value)
        assertTrue(opened is AppResult.Failure)
    }

    @Test
    fun `v2 open with tampered ciphertext fails`() {
        val envelope = LxmfSealedEnvelope()
        val recipientPriv = Curve25519.generatePrivate()
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val plaintext = "sealed lxmf v2 body".encodeToByteArray()
        val sealed = envelope.sealV2(recipientPub, plaintext)
        assertTrue(sealed is AppResult.Success)
        val env = (sealed as AppResult.Success).value
        val tamperedCt = env.ciphertext.copyOf()
        tamperedCt[tamperedCt.lastIndex] = (tamperedCt.last().toInt() xor 0x01).toByte()
        val tampered = env.copy(ciphertext = tamperedCt)
        val opened = try {
            envelope.openV2(recipientPriv, tampered)
        } catch (t: Throwable) {
            fail("openV2() threw on tampered ciphertext: $t")
        }
        assertTrue(opened is AppResult.Failure)
    }

    @Test
    fun `v2 seal pads distinct short messages to the same bucket`() {
        val envelope = LxmfSealedEnvelope()
        val recipientPriv = Curve25519.generatePrivate()
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val a = envelope.sealV2(recipientPub, ByteArray(10) { 1 })
        val b = envelope.sealV2(recipientPub, ByteArray(20) { 2 })
        assertTrue(a is AppResult.Success)
        assertTrue(b is AppResult.Success)
        assertEquals(
            (a as AppResult.Success).value.ciphertext.size,
            (b as AppResult.Success).value.ciphertext.size,
        )
        val opened = envelope.openV2(recipientPriv, a.value)
        assertTrue(opened is AppResult.Success)
        assertContentEquals(ByteArray(10) { 1 }, (opened as AppResult.Success).value)
    }

    @Test
    fun `v2 seal round-trips payload with trailing zeros`() {
        val envelope = LxmfSealedEnvelope()
        val recipientPriv = Curve25519.generatePrivate()
        val recipientPub = Curve25519.publicFromPrivate(recipientPriv)
        val plaintext = byteArrayOf(1, 2, 0, 0)
        val sealed = envelope.sealV2(recipientPub, plaintext)
        assertTrue(sealed is AppResult.Success)
        val opened = envelope.openV2(recipientPriv, (sealed as AppResult.Success).value)
        assertTrue(opened is AppResult.Success)
        assertContentEquals(plaintext, (opened as AppResult.Success).value)
    }
}
