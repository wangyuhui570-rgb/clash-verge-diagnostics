package com.follow.clash.update

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class DeltaFormatTest {
    private val keys = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    private val public = Base64.getEncoder().encodeToString(keys.public.encoded)
    private val digest = "a".repeat(64)

    private fun manifest(patchName: String = "delta-10-11.fcd"): ByteArray =
        listOf(
            "FLCLASH-ANDROID-DELTA-1", "io.example.diagnostic", "10", "11",
            "1024", "50", "1024", digest, digest, digest, patchName, "",
        ).joinToString("\n").toByteArray()

    private fun signed(body: ByteArray, trustedBody: ByteArray = body): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(keys.private)
            update(trustedBody)
            sign()
        }
        val encoder = Base64.getEncoder()
        return "${encoder.encodeToString(body)}\n${encoder.encodeToString(signature)}\n".toByteArray()
    }

    private fun verify(encoded: ByteArray) =
        DeltaFormat.verifyManifest(encoded, public, Base64.getDecoder()::decode)

    @Test
    fun acceptsOnlyMatchingSignedManifest() {
        assertEquals(11L, verify(signed(manifest())).targetVersion)
        val altered = manifest().decodeToString().replace("\n50\n", "\n51\n").toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            verify(signed(altered, trustedBody = manifest()))
        }
    }

    @Test
    fun blocksWrongAssetNamesEvenWhenSigned() {
        for (name in listOf("../payload.fcd", "https://example.org/payload.fcd", "delta-10-12.fcd"))
            assertThrows(IllegalArgumentException::class.java) { verify(signed(manifest(name))) }
    }

    @Test
    fun blocksOversizedAndNonUpgradesEvenWhenSigned() {
        for ((old, new) in listOf("11" to "10", "1024" to "999999999", "50" to "1024")) {
            val transformed = manifest().decodeToString().replace("\n$old\n", "\n$new\n")
            assertThrows(IllegalArgumentException::class.java) {
                verify(signed(transformed.toByteArray()))
            }
        }
    }

    private fun apply(offset: Int, trailing: Boolean = false, targetSize: Long = 4): ByteArray {
        val base = Files.createTempFile("fcd-delta-test", ".base").toFile()
        return try {
            base.writeText("abcde")
            val bytes = ByteArrayOutputStream()
            DataOutputStream(bytes).use {
                it.writeBytes("FCDLT001")
                it.writeByte(0)
                it.writeInt(offset)
                it.writeInt(2)
                it.writeByte(1)
                it.writeInt(2)
                it.writeBytes("XY")
                it.writeByte(255)
                if (trailing) it.writeByte(0)
            }
            val output = ByteArrayOutputStream()
            DeltaFormat.apply(base, ByteArrayInputStream(bytes.toByteArray()), output, targetSize)
            output.toByteArray()
        } finally {
            base.delete()
        }
    }

    @Test
    fun reconstructsExactBytesAndRejectsUnboundedWrites() {
        assertArrayEquals("bcXY".toByteArray(), apply(1))
        assertThrows(IllegalArgumentException::class.java) { apply(-1) }
        assertThrows(IllegalArgumentException::class.java) { apply(4) }
        assertThrows(IllegalArgumentException::class.java) { apply(1, trailing = true) }
        assertThrows(IllegalArgumentException::class.java) { apply(1, targetSize = 3) }
    }
}
