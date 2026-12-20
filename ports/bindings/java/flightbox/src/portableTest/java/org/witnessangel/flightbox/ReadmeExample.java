// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * The Java example of ports/bindings/java/README.md: the method {@code encryptRecording}, from its signature to the end
 * of the class, is the block of the README, which ReadmeExampleTest checks, and runs.
 */
final class ReadmeExample {
    private ReadmeExample() {}

    static File encryptRecording(File profileFile, File recordingFile, File outputDirectory, String basename)
            throws FlightboxException, IOException {
        EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(DocumentFormat.CBOR);
        File cryptainerFile = new File(outputDirectory, basename + options.getDocumentFormat().getCryptainerSuffix());
        File payloadFile = new File(cryptainerFile.getPath() + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX);
        // Metadata values: null, Boolean, Byte, Short, Integer, Long, String, byte[], UUID, Lists and Maps of them
        Map<String, Object> metadataValues = new LinkedHashMap<>();
        metadataValues.put("device_id", "fb-07");
        metadataValues.put("sequence", 42);
        metadataValues.put("negative", -(1L << 40));
        metadataValues.put("flags", Arrays.asList(true, false, null));
        metadataValues.put("recording_uid", UUID.fromString("12345678-1234-4234-8234-123456789abc"));
        metadataValues.put("raw", new byte[] {0x00, 0x01, (byte) 0xfe, (byte) 0xff});
        metadataValues.put("empty", new LinkedHashMap<String, Object>());
        try {
            CryptainerMetadata metadata = CryptainerMetadata.of(metadataValues);
            try (DeviceProfile profile = DeviceProfile.load(readFile(profileFile));
                    FileOutputStream payloadStream = new FileOutputStream(payloadFile);
                    CryptainerEncryptor encryptor =
                            CryptainerEncryptor.createOffloaded(profile, metadata, options, payloadStream)) {
                // Blocking and CPU-bound: not on the Android main thread for large payloads
                try (InputStream recording = new FileInputStream(recordingFile)) {
                    encryptor.encryptAll(recording);
                }
                FinishedCryptainer cryptainer = encryptor.finalizeCryptainer();
                // The payload file is complete and on storage before the cryptainer file is written
                payloadStream.getFD().sync();
                try (FileOutputStream output = new FileOutputStream(cryptainerFile)) {
                    cryptainer.writeTo(output);
                    output.getFD().sync();
                }
            }
        } catch (FlightboxException | IOException | RuntimeException error) {
            // No partial output: a failed encryption leaves neither file
            payloadFile.delete();
            cryptainerFile.delete();
            if (error instanceof FlightboxException) {
                FlightboxException failure = (FlightboxException) error;
                switch (failure.getStatus()) {
                    case INVALID_PROFILE:
                    case UNSUPPORTED_FORMAT:
                    case DECODING_ERROR:
                        throw new IllegalArgumentException(
                                "unusable device profile: " + failure.getStatusName() + " at '"
                                        + failure.getErrorLocation() + "'",
                                failure);
                    default:
                        break;
                }
            }
            throw error;
        }
        return cryptainerFile;
    }

    // File.toPath and Files.readAllBytes are API level 26: a FileInputStream works from API level 24
    private static byte[] readFile(File file) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            for (int count; (count = input.read(buffer)) >= 0; ) {
                content.write(buffer, 0, count);
            }
            return content.toByteArray();
        }
    }
}
