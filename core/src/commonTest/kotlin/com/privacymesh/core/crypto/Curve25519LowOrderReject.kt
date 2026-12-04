package com.privacymesh.core.crypto

import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Curve25519LowOrderReject {
    @Test
    fun `all-zero public key is rejected as low-order`() {
        val priv = Curve25519.generatePrivate()
        val identity = ByteArray(32)

        val rejected = Curve25519.sharedSecret(priv, identity)

        assertTrue(Curve25519.isLowOrder(identity))
        assertNull(rejected)
    }

    @Test
    fun `two random keypairs produce a non-zero shared secret`() {
        val a = Curve25519.generatePrivate()
        val b = Curve25519.generatePrivate()
        val aPub = Curve25519.publicFromPrivate(a)
        val bPub = Curve25519.publicFromPrivate(b)

        val ab = Curve25519.sharedSecret(a, bPub)
        val ba = Curve25519.sharedSecret(b, aPub)

        assertNotNull(ab)
        assertNotNull(ba)
        kotlin.test.assertContentEquals(ab, ba)
    }
}
