package com.privacymesh.core.crypto

import com.privacymesh.core.util.AppResult
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class IdentityX25519BirationalTest {
    @Test
    fun `rfc8032 test1 ed25519 pk maps to x25519 of clamped sha512 seed`() {
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val edPk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val expectedX = hex("d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e")

        val fromPk = IdentityDerivation.identityX25519FromSignPk(edPk)
        assertNotNull(fromPk)
        assertContentEquals(expectedX, fromPk)

        val nacl = NaclBridge()
        val priv = IdentityDerivation.x25519Private(seed, nacl)
        assertTrue(priv is AppResult.Success, "x25519Private failed: $priv")
        val pub = Curve25519.publicFromPrivate((priv as AppResult.Success).value)
        assertContentEquals(expectedX, pub)
        assertContentEquals(expectedX, nacl.ed25519PkToX25519(edPk))
    }

    @Test
    fun `wrong length sign pk is rejected`() {
        assertTrue(IdentityDerivation.identityX25519FromSignPk(ByteArray(31)) == null)
    }

    private fun hex(s: String): ByteArray {
        require(s.length % 2 == 0)
        return ByteArray(s.length / 2) { i ->
            s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
