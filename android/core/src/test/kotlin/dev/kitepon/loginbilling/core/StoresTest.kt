package dev.kitepon.loginbilling.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File

class StoresTest {
    @Test fun memoryStore() {
        val passes = MemoryPassStore()
        assertNull(passes.get())
        passes.set("P")
        assertEquals("P", passes.get())
        passes.delete()
        assertNull(passes.get())
    }

    // Contract 1.23: each case starts from a directory that does not exist (a fresh install).
    @Test fun aStoreThatDoesNotExistYetIsNoPassAndADeleteThatFailsIsAnError() {
        val top = kotlin.io.path.createTempDirectory().toFile()
        try {
            val files = LibraryFiles(File(top, "not/made/yet"))
            assertNull(files.read("pass"))
            files.delete("pass")
            assertFalse("delete changes nothing", File(top, "not").exists())
            files.write("pass", "P".toByteArray())
            assertEquals("P", files.read("pass")!!.decodeToString())
            val dir = File(top, "not/made/yet")
            dir.setWritable(false)
            try {
                assertEquals("pass_store_unavailable", assertThrows(LoginBillingException::class.java) { files.delete("pass") }.code)
                assertEquals("the record stays and is still read", "P", files.read("pass")!!.decodeToString())
            } finally { dir.setWritable(true) }
        } finally { top.deleteRecursively() }
    }
}
