package com.follow.clash.update

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

internal object DeltaFormat {
    const val maxApkBytes = 300L * 1024 * 1024
    const val maxManifestBytes = 4096L
    const val maxOps = 100_000
    private val magic = "FCDLT001".toByteArray(Charsets.US_ASCII)
    private val shaPattern = Regex("[0-9a-f]{64}")
    private val packagePattern = Regex("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+")
    private val decimalPattern = Regex("[1-9][0-9]{0,14}")
    private val namePattern = Regex("delta-[0-9]+-[0-9]+\\.fcd")
    private val hex = "0123456789abcdef"

    data class Manifest(
        val packageName: String,
        val baseVersion: Long,
        val targetVersion: Long,
        val baseSize: Long,
        val patchSize: Long,
        val targetSize: Long,
        val baseSha: String,
        val patchSha: String,
        val targetSha: String,
        val patchName: String,
    )

    fun verifyManifest(encoded: ByteArray, spki: String, decode: (String) -> ByteArray): Manifest {
        require(encoded.size.toLong() <= maxManifestBytes)
        val envelope = encoded.toString(Charsets.US_ASCII).split('\n')
        require(envelope.size == 3 && envelope[2].isEmpty())
        val content = decode(envelope[0])
        val signature = decode(envelope[1])
        val key = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(decode(spki)))
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(content)
            verify(signature)
        }
        require(verified)
        val fields = content.toString(Charsets.US_ASCII).split('\n')
        require(fields.size == 12 && fields.last().isEmpty())
        require(fields[0] == "FLCLASH-ANDROID-DELTA-1")
        require(packagePattern.matches(fields[1]))
        require(fields.subList(2, 7).all(decimalPattern::matches))
        require(fields.subList(7, 10).all(shaPattern::matches))
        require(namePattern.matches(fields[10]))
        val (baseVersion, targetVersion, baseSize, patchSize, targetSize) =
            fields.subList(2, 7).map(String::toLong)
        require(targetVersion > baseVersion)
        require(baseSize in 1L..maxApkBytes && targetSize in 1L..maxApkBytes)
        require(patchSize in 10L until targetSize)
        require(fields[10] == "delta-$baseVersion-$targetVersion.fcd")
        return Manifest(
            fields[1], baseVersion, targetVersion, baseSize, patchSize,
            targetSize, fields[7], fields[8], fields[9], fields[10],
        )
    }

    fun apply(base: File, patch: InputStream, output: OutputStream, targetSize: Long) {
        val raw = DataInputStream(BufferedInputStream(patch))
        val header = ByteArray(magic.size)
        raw.readFully(header)
        require(header.contentEquals(magic))
        require(targetSize in 1L..maxApkBytes)
        RandomAccessFile(base, "r").use { source ->
            val buffer = ByteArray(64 * 1024)
            var written = 0L
            var ops = 0
            while (true) {
                val kind = raw.readUnsignedByte()
                if (kind == 255) break
                require(++ops <= maxOps)
                require(kind == 0 || kind == 1)
                val offset = if (kind == 0) raw.readInt().toLong() else 0
                val length = raw.readInt().toLong()
                require(length in 1..(targetSize - written))
                if (kind == 0) {
                    require(offset >= 0 && length <= source.length() - offset)
                    source.seek(offset)
                }
                var left = length
                while (left > 0) {
                    val size = minOf(left, buffer.size.toLong()).toInt()
                    if (kind == 0) source.readFully(buffer, 0, size)
                    else raw.readFully(buffer, 0, size)
                    output.write(buffer, 0, size)
                    left -= size
                }
                written += length
            }
            require(written == targetSize && raw.read() == -1)
        }
    }

    fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        file.inputStream().use { stream ->
            while (true) {
                val read = stream.read(buffer)
                if (read == -1) break
                digest.update(buffer, 0, read)
            }
        }
        return buildString(64) {
            for (b in digest.digest()) {
                val n = b.toInt() and 255
                append(hex[n ushr 4])
                append(hex[n and 15])
            }
        }
    }
}
