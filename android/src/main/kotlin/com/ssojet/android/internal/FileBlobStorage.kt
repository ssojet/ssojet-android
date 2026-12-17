package com.ssojet.android.internal

import android.util.AtomicFile
import com.ssojet.BlobStorage
import java.io.File
import java.io.FileNotFoundException

/**
 * Blobs as files under [dir], written atomically with [AtomicFile]. The SDK
 * puts [dir] under `noBackupFilesDir`, so ciphertext is never copied to a
 * cloud backup or another device (where the Keystore key would not exist).
 */
internal class FileBlobStorage(
    private val dir: File,
) : BlobStorage {
    private fun file(name: String): AtomicFile {
        require(NAME.matches(name)) { "Invalid blob name" }
        return AtomicFile(File(dir, name))
    }

    override fun read(name: String): ByteArray? =
        try {
            file(name).readFully()
        } catch (_: FileNotFoundException) {
            null
        }

    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        if (!dir.isDirectory && !dir.mkdirs()) throw java.io.IOException("Cannot create the SSOJet storage directory")
        val f = file(name)
        val out = f.startWrite()
        try {
            out.write(bytes)
            f.finishWrite(out)
        } catch (e: java.io.IOException) {
            f.failWrite(out)
            throw e
        }
    }

    override fun delete(name: String) {
        file(name).delete()
    }

    private companion object {
        val NAME = Regex("^[a-z]+-[0-9a-f]{32}$")
    }
}
