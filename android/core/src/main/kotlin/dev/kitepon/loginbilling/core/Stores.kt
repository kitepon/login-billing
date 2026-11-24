package dev.kitepon.loginbilling.core

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** Holds the one current record in the platform's protected storage (the local form's sealed record). */
interface PassStore {
    fun get(): String?
    fun set(pass: String)
    fun delete()
}

class MemoryPassStore : PassStore {
    private var pass: String? = null
    override fun get() = pass
    override fun set(pass: String) { this.pass = pass }
    override fun delete() { pass = null }
}

/** Small files in one directory; a write replaces the file whole (write aside, then rename). On Android the directory is under noBackupFilesDir. */
class LibraryFiles(private val dir: File) {
    @Synchronized fun read(name: String): ByteArray? = File(dir, name).takeIf { it.exists() }?.readBytes()

    @Synchronized fun write(name: String, bytes: ByteArray) {
        dir.mkdirs()
        val aside = File(dir, "$name.tmp")
        aside.writeBytes(bytes)
        Files.move(aside.toPath(), File(dir, name).toPath(), StandardCopyOption.ATOMIC_MOVE)
    }

    /** Contract 1.23: nothing there (no file, no folder) is deleted already; a file that stays is pass_store_unavailable, never "removed". */
    @Synchronized fun delete(name: String) {
        val f = File(dir, name)
        if (!f.delete() && f.exists()) throw LoginBillingException("pass_store_unavailable")
    }
}
