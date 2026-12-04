package com.privacymesh.core.messaging

import com.privacymesh.core.crypto.Curve25519
import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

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
}
