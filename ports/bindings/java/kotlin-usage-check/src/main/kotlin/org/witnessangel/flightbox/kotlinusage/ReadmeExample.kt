// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Kotlin example of ports/bindings/java/README.md, compiled with warnings as errors and run by the tests of this
// module (task 4.15): the Java API used from Kotlin alone, with use {}, properties and nullness from JSpecify.

package org.witnessangel.flightbox.kotlinusage

import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import org.witnessangel.flightbox.CryptainerEncryptor
import org.witnessangel.flightbox.CryptainerMetadata
import org.witnessangel.flightbox.DeviceProfile
import org.witnessangel.flightbox.DocumentFormat
import org.witnessangel.flightbox.EncryptorOptions
import org.witnessangel.flightbox.FlightboxException
import org.witnessangel.flightbox.FlightboxStatus

/**
 * Encrypts a recording into `<basename>.crypt.cbor` and its payload file `<basename>.crypt.cbor.payload`, in
 * [outputDirectory], with the device profile of [profileFile], and returns the cryptainer file.
 */
fun encryptRecording(profileFile: File, recordingFile: File, outputDirectory: File, basename: String): File {
    val options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR)
    val cryptainerFile = File(outputDirectory, basename + options.documentFormat.cryptainerSuffix)
    val payloadFile = File(cryptainerFile.path + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX)
    // Metadata values: null, Boolean, Byte, Short, Int, Long, String, ByteArray, UUID, lists and maps of them
    val metadata = CryptainerMetadata.of(
        mapOf(
            "device_id" to "fb-07",
            "sequence" to 42,
            "negative" to -(1L shl 40),
            "flags" to listOf(true, false, null),
            "recording_uid" to UUID.fromString("12345678-1234-4234-8234-123456789abc"),
            "raw" to byteArrayOf(0x00, 0x01, 0xfe.toByte(), 0xff.toByte()),
            "empty" to emptyMap<String, Any?>(),
        ),
    )
    try {
        DeviceProfile.load(profileFile.readBytes()).use { profile ->
            check(profile.limits.maxKeyCipherNestingDepth >= 1)
            FileOutputStream(payloadFile).use { payloadStream ->
                CryptainerEncryptor.createOffloaded(profile, metadata, options, payloadStream).use { encryptor ->
                    // Blocking and CPU-bound: not on the Android main thread for large payloads
                    recordingFile.inputStream().use { recording -> encryptor.encryptAll(recording) }
                    val cryptainer = encryptor.finalizeCryptainer()
                    // The payload file is complete and on storage before the cryptainer file is written
                    payloadStream.fd.sync()
                    FileOutputStream(cryptainerFile).use { output ->
                        cryptainer.writeTo(output)
                        output.fd.sync()
                    }
                }
            }
        }
    } catch (error: Exception) {
        // No partial output: a failed encryption leaves neither file
        payloadFile.delete()
        cryptainerFile.delete()
        if (error is FlightboxException) {
            when (error.status) {
                FlightboxStatus.INVALID_PROFILE, FlightboxStatus.UNSUPPORTED_FORMAT, FlightboxStatus.DECODING_ERROR ->
                    throw IllegalArgumentException(
                        "unusable device profile: ${error.statusName} at '${error.errorLocation}'", error)
                else -> {}
            }
        }
        throw error
    }
    return cryptainerFile
}
