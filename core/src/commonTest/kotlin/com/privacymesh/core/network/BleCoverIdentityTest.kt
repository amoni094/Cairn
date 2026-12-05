package com.privacymesh.core.network

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class BleCoverIdentityTest {
    @Test
    fun `daily uuid is rfc4122 version 4`() {
        val uuid = BleCoverIdentity.dailyCharacteristicUuid(1_700_000_000_000L)
        assertEquals(36, uuid.length)
        assertEquals('4', uuid[14])
        assertTrue(uuid[19] in setOf('8', '9', 'a', 'b'))
        assertEquals(BleCoverIdentity.COVER_SERVICE_SHORT.lowercase(), "180f")
    }

    @Test
    fun `uuid rotates across days`() {
        val a = BleCoverIdentity.dailyCharacteristicUuid(0L)
        val b = BleCoverIdentity.dailyCharacteristicUuid(BleCoverIdentity.DAY_MS)
        assertNotEquals(a, b)
    }
}
