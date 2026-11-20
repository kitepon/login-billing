package dev.kitepon.loginbilling

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator

class AesGcmBoxTest {
    private fun box() = AesGcmBox(KeyGenerator.getInstance("AES").apply { init(256) }.generateKey())

    @Test fun roundTripWithAFreshIvEachTime() {
        val box = box()
        val plain = "pass.value".toByteArray()
        val a = box.seal(plain)
        val b = box.seal(plain)
        assertFalse(a.contentEquals(b))
        assertArrayEquals(plain, box.open(a))
        assertEquals(12 + plain.size + 16, a.size)
    }

    @Test fun damagedOrForeignDataIsRejected() {
        val box = box()
        val sealed = box.seal("pass".toByteArray())
        sealed[sealed.size - 1] = (sealed.last().toInt() xor 1).toByte()
        assertThrows(GeneralSecurityException::class.java) { box.open(sealed) }
        assertThrows(GeneralSecurityException::class.java) { box().open(box.seal("pass".toByteArray())) }
    }
}
