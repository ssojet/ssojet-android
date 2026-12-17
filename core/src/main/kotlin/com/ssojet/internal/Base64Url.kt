package com.ssojet.internal

// java.util.Base64 needs Android API 26 and this library supports 24, so the
// SDK carries its own strict base64url (RFC 4648 section 5) codec.

private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
private const val STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
private const val BITS_PER_CHAR = 6
private const val BYTE_MASK = 0xff
private const val SIX_BITS = 0x3f

private val DECODE: IntArray =
    IntArray(128) { -1 }.also { table -> ALPHABET.forEachIndexed { i, c -> table[c.code] = i } }

internal object Base64Url {
    /** Unpadded base64url. */
    fun encode(bytes: ByteArray): String = encodeWith(bytes, ALPHABET, pad = false)

    /** Padded standard base64, for storage. */
    fun encodeStd(bytes: ByteArray): String = encodeWith(bytes, STD_ALPHABET, pad = true)

    fun decodeStd(s: String): ByteArray {
        val trimmed = s.trimEnd('=')
        require(s.length % 4 == 0 && s.length - trimmed.length <= 2) { "Invalid base64" }
        return decode(trimmed.replace('+', '-').replace('/', '_'))
    }

    private fun encodeWith(
        bytes: ByteArray,
        alphabet: String,
        pad: Boolean,
    ): String {
        val sb = StringBuilder((bytes.size + 2) / 3 * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and BYTE_MASK
            val b1 = if (i + 1 < bytes.size) bytes[i + 1].toInt() and BYTE_MASK else 0
            val b2 = if (i + 2 < bytes.size) bytes[i + 2].toInt() and BYTE_MASK else 0
            val n = (b0 shl 16) or (b1 shl 8) or b2
            val chars = minOf(4, (bytes.size - i) * 8 / BITS_PER_CHAR + 1)
            for (k in 0 until 4) {
                if (k < chars) {
                    sb.append(alphabet[(n shr (18 - k * BITS_PER_CHAR)) and SIX_BITS])
                } else if (pad) {
                    sb.append('=')
                }
            }
            i += 3
        }
        return sb.toString()
    }

    /** Decodes unpadded base64url. Throws [IllegalArgumentException] on anything else. */
    fun decode(s: String): ByteArray {
        require(s.length % 4 != 1) { "Invalid base64url length" }
        val out = ByteArray(s.length * BITS_PER_CHAR / 8)
        var acc = 0
        var bits = 0
        var o = 0
        for (c in s) {
            val v = if (c.code < 128) DECODE[c.code] else -1
            require(v >= 0) { "Invalid base64url character" }
            acc = (acc shl BITS_PER_CHAR) or v
            bits += BITS_PER_CHAR
            if (bits >= 8) {
                bits -= 8
                out[o++] = (acc shr bits).toByte()
                acc = acc and ((1 shl bits) - 1)
            }
        }
        // Leftover bits must be zero (canonical encoding only).
        require(acc and ((1 shl bits) - 1) == 0) { "Non-canonical base64url" }
        return out
    }
}
