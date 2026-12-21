// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.kotlinusage

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.witnessangel.flightbox.CryptainerEncryptor
import org.witnessangel.flightbox.CryptainerFiles
import org.witnessangel.flightbox.CryptainerLayout
import org.witnessangel.flightbox.DeviceProfile
import org.witnessangel.flightbox.DocumentFormat
import org.witnessangel.flightbox.EncryptorLimits
import org.witnessangel.flightbox.EncryptorOptions
import org.witnessangel.flightbox.FlightboxException
import org.witnessangel.flightbox.FlightboxFileOutput
import org.witnessangel.flightbox.FlightboxLibrary
import org.witnessangel.flightbox.FlightboxStatus

/**
 * Runs the Kotlin example of the README (scenario "Kotlin example" of the Java spec). With the system property
 * wa.flightbox.binding.outputs.dir, its outputs are kept with a manifest.json for
 * ports/bindings/tests/test_binding_outputs_decryption.py, which decrypts them with wacryptolib.
 */
class ReadmeExampleTest {
    private val profileName = "synthetic_all_payload_algos"

    /** The device profile of a golden case, from the golden cases file given by the build. */
    private fun goldenCaseProfile(): ByteArray {
        val text = File(System.getProperty("wa.flightbox.golden.cases")).readText()
        val start = text.indexOf("\"name\": \"$profileName/")
        check(start >= 0) { "no golden case of $profileName" }
        val match = Regex("\"profile_cbor_base64\": \"([^\"]+)\"").find(text, start)
            ?: error("no profile in the golden case of $profileName")
        return Base64.getDecoder().decode(match.groupValues[1])
    }

    private fun recording(size: Int): ByteArray = ByteArray(size) { index -> (index * 31 + index / 256).toByte() }

    @Test
    fun theExampleWritesACryptainerAndItsPayloadFile() {
        val outputsDirectory = System.getProperty("wa.flightbox.binding.outputs.dir")?.takeIf { it.isNotEmpty() }
        val directory = outputsDirectory?.let { File(it).apply { deleteRecursively(); mkdirs() } }
            ?: Files.createTempDirectory("kotlin-usage-check-").toFile()
        val profileFile = File(directory, "profile.cbor").apply { writeBytes(goldenCaseProfile()) }
        val payload = recording(300_000)
        val recordingFile = File(directory, "recording.bin").apply { writeBytes(payload) }

        val cryptainerFile = encryptRecording(profileFile, recordingFile, directory, "kotlin_example")

        assertEquals(File(directory, "kotlin_example.crypt.cbor"), cryptainerFile)
        val payloadFile = File(directory, "kotlin_example.crypt.cbor.payload")
        assertTrue(payloadFile.length() >= payload.size)
        assertTrue(cryptainerFile.length() > 0)
        // A WA-CBOR document is a map
        assertEquals(0xa0, cryptainerFile.readBytes()[0].toInt() and 0xe0)
        if (outputsDirectory != null) {
            profileFile.delete()
            recordingFile.delete()
            val digest = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
            File(directory, "manifest.json").writeText(
                """{"outputs": [{"name": "kotlin_readme_example", "profile_name": "$profileName", """ +
                    """"cryptainer": "kotlin_example.crypt.cbor", "payload_file": "kotlin_example.crypt.cbor.payload", """ +
                    """"metadata_name": "ascii", "payload_sha256": "$digest"}]}""",
            )
        } else {
            directory.deleteRecursively()
        }
    }

    @Test
    fun aRefusedProfileLeavesNoFile() {
        val directory = Files.createTempDirectory("kotlin-usage-check-").toFile()
        try {
            val profileFile = File(directory, "profile.cbor").apply { writeBytes(byteArrayOf(0x01, 0x02)) }
            val recordingFile = File(directory, "recording.bin").apply { writeBytes(recording(10)) }
            val error = assertThrows(IllegalArgumentException::class.java) {
                encryptRecording(profileFile, recordingFile, directory, "refused")
            }
            assertTrue(error.message, error.cause is FlightboxException)
            assertFalse(File(directory, "refused.crypt.cbor").exists())
            assertFalse(File(directory, "refused.crypt.cbor.payload").exists())
        } finally {
            directory.deleteRecursively()
        }
    }

    /** The Kotlin block of the README is the function compiled and run here, from its signature to its end. */
    @Test
    fun theReadmeShowsThisExample() {
        val readme = File(System.getProperty("wa.flightbox.readme")).readText().replace("\r\n", "\n")
        val block = Regex("```kotlin\n(.*?)```", RegexOption.DOT_MATCHES_ALL).find(readme)?.groupValues?.get(1)
            ?: error("no Kotlin block in the README")
        val source = File(System.getProperty("wa.flightbox.readme.example")).readText().replace("\r\n", "\n")
        val function = source.substring(source.indexOf("fun encryptRecording("))
        assertEquals(function, block)
    }

    /** Properties, use {} and the status enum, as Kotlin sees the Java API. */
    @Test
    fun theJavaApiReadsAsKotlin() {
        val limits = EncryptorLimits.defaults().withMaxCborNestingDepth(16)
        assertEquals(16, limits.maxCborNestingDepth)
        assertEquals(EncryptorOptions.defaults().payloadProcessingSliceSize, 4096)
        val profile = DeviceProfile.load(goldenCaseProfile(), limits)
        profile.use { assertFalse(it.isClosed) }
        assertTrue(profile.isClosed)
        val error = assertThrows(FlightboxException::class.java) {
            CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())
        }
        assertEquals(FlightboxStatus.WRONG_STATE, error.status)
        assertEquals("WA_STATUS_WRONG_STATE", error.statusName)
        assertEquals("", error.errorLocation)
        DeviceProfile.load(goldenCaseProfile()).use { open ->
            val document = CryptainerEncryptor.encryptPayloadInOneCall(open, null, EncryptorOptions.defaults(), recording(100))
            assertArrayEquals("{".toByteArray(), document.copyOfRange(0, 1))
        }
    }

    /** Scenario "Build information of a release binding": this module runs against the release library. */
    @Test
    fun theBuildInformationOfTheReleaseLibrary() {
        val information = FlightboxLibrary.getBuildInformation()
        assertEquals("java", information.implementation)
        assertEquals(FlightboxLibrary.getVersion(), information.version)
        assertTrue(information.nativeLibraryVersion, information.nativeLibraryVersion.matches(Regex("""\d+\.\d+\.\d+""")))
        assertEquals("RUSTCRYPTO", information.backend)
        assertEquals(listOf(DocumentFormat.EXTENDED_JSON, DocumentFormat.CBOR), information.documentFormats)
        assertFalse(information.isTestSupport)
    }

    /** The file helper as Kotlin sees it: the payload file is nullable, and an existing file is refused. */
    @Test
    fun theFileHelperReadsAsKotlin() {
        val directory = Files.createTempDirectory("kotlin-usage-check-").toFile()
        try {
            DeviceProfile.load(goldenCaseProfile()).use { profile ->
                val options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR)
                val basename = CryptainerFiles.normalizeCryptainerBasename("Clip.CRYPT.JSON")
                assertEquals("Clip", basename)
                assertEquals("Clip.crypt.cbor", CryptainerFiles.cryptainerFileName(basename, options.documentFormat))
                val files = CryptainerFiles.encryptToFiles(
                    profile, null, options, recording(1000).inputStream(), directory, basename, CryptainerLayout.OFFLOADED)
                assertEquals(File(directory, "Clip.crypt.cbor"), files.cryptainerFile)
                assertEquals(File(directory, "Clip.crypt.cbor.payload"), files.payloadFile)
                val inline = CryptainerFiles.encryptToFiles(
                    profile, null, options, recording(10).inputStream(), directory, "Inline", CryptainerLayout.INLINE)
                assertNull(inline.payloadFile)
                val existing = assertThrows(FileAlreadyExistsException::class.java) {
                    CryptainerFiles.encryptToFiles(
                        profile, null, options, recording(10).inputStream(), directory, "Inline", CryptainerLayout.INLINE)
                }
                assertEquals(File(directory, "Inline.crypt.cbor").path, existing.file)
                val flightbox = CryptainerFiles.encryptToFiles(
                    profile, null, options, recording(1000).inputStream(), directory, "Clip.crypt.cbor",
                    CryptainerLayout.FLIGHTBOX_FILE)
                assertEquals(File(directory, "Clip.flightbox"), flightbox.cryptainerFile)
                assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName("Clip.FLIGHTBOX"))
                assertNull(flightbox.payloadFile)
                assertFalse(File(directory, "Clip.flightbox" + CryptainerEncryptor.TEMPORARY_FILE_SUFFIX).exists())
            }
        } finally {
            directory.deleteRecursively()
        }
    }

    /**
     * A flightbox file as Kotlin writes it: an object implementing the two calls of [FlightboxFileOutput], and the
     * ready-made output over a [FileChannel]; the file starts with its label and ends with the finished cryptainer.
     */
    @Test
    fun aFlightboxFileReadsAsKotlin() {
        val directory = Files.createTempDirectory("kotlin-usage-check-").toFile()
        try {
            assertEquals(".flightbox", CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX)
            assertEquals("~", CryptainerEncryptor.TEMPORARY_FILE_SUFFIX)
            DeviceProfile.load(goldenCaseProfile()).use { profile ->
                val fileBytes = ByteArrayOutputStream()
                var commits = 0
                val memoryOutput = object : FlightboxFileOutput {
                    override fun write(bytes: ByteArray) {
                        fileBytes.write(bytes)
                    }

                    override fun commit() {
                        commits++
                    }
                }
                // The document format of the options is ignored: the documents of a flightbox file are WA-CBOR
                val tail = CryptainerEncryptor.createFlightboxFile(profile, null, EncryptorOptions.defaults(), memoryOutput)
                    .use { encryptor ->
                        assertTrue(encryptor.isFlightboxFile)
                        assertTrue(encryptor.isOffloaded)
                        assertEquals(DocumentFormat.CBOR, encryptor.documentFormat)
                        encryptor.encryptChunk(recording(100))
                        encryptor.encryptChunk(recording(50))
                        val finished = encryptor.finalizeCryptainer()
                        assertEquals(".flightbox", finished.cryptainerSuffix)
                        finished.toByteArray()
                    }
                assertEquals(2, commits)
                val file = fileBytes.toByteArray()
                assertArrayEquals("WACSCBOR".toByteArray(), file.copyOfRange(4, 12))
                assertArrayEquals(tail, file.copyOfRange(file.size - tail.size, file.size))

                val path = File(directory, "Clip.flightbox").toPath()
                FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
                    CryptainerEncryptor.createFlightboxFile(profile, null, EncryptorOptions.defaults(), FlightboxFileOutput.of(channel))
                        .use { encryptor ->
                            encryptor.encryptAll(recording(1000).inputStream())
                            encryptor.finalizeCryptainer()
                        }
                }
                assertTrue(Files.size(path) > 1000)
            }
        } finally {
            directory.deleteRecursively()
        }
    }
}
