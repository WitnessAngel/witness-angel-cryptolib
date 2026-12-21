// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assume.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import org.jspecify.annotations.Nullable;

/** What the tests need to know of where they run, and helpers shared by the test classes. */
final class TestEnvironment {
    private static @Nullable Boolean testSupportBuild;

    private TestEnvironment() {}

    static boolean isAndroid() {
        return "Dalvik".equals(System.getProperty("java.vm.name"));
    }

    /** Whether java.nio.file exists: on every JVM, and on Android from API level 26 (read by reflection). */
    static boolean hasJavaNioFile() {
        if (!isAndroid()) {
            return true;
        }
        try {
            return Class.forName("android.os.Build$VERSION").getField("SDK_INT").getInt(null) >= 26;
        } catch (ReflectiveOperationException error) {
            throw new AssertionError(error);
        }
    }

    static synchronized boolean isTestSupportBuild() {
        if (testSupportBuild == null) {
            testSupportBuild = FlightboxTestSupport.isTestSupportBuild();
        }
        return testSupportBuild;
    }

    /** Skip a test needing the deterministic generator or another test-support native on a release library. */
    static void assumeTestSupportBuild() {
        assumeTrue("needs the test-support native library", isTestSupportBuild());
    }

    /** The profile of the interop suite used where any profile does: RSA, Shamir and an authenticator. */
    static final String CORPUS_PROFILE_NAME = "current_05_shamir_authenticators";

    static DeviceProfile loadCorpusProfile() throws FlightboxException {
        return DeviceProfile.load(TestData.goldenProfile(CORPUS_PROFILE_NAME));
    }

    static EncryptorOptions options(DocumentFormat format) {
        return EncryptorOptions.defaults().withDocumentFormat(format);
    }

    /** An inline or offloaded deterministic encryption, chunk by chunk; returns the document and the payload ciphertext. */
    static byte[][] encryptDeterministically(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            boolean offloaded,
            byte[] payload,
            int chunkSize,
            long seed)
            throws FlightboxException, IOException {
        ByteArrayOutputStream payloadStream = new ByteArrayOutputStream();
        try (CryptainerEncryptor encryptor = offloaded
                ? FlightboxTestSupport.createDeterministicOffloaded(
                        profile, metadata, options, payloadStream, seed, FlightboxTestSupport.DEFAULT_START_TIME)
                : FlightboxTestSupport.createDeterministicInline(
                        profile, metadata, options, seed, FlightboxTestSupport.DEFAULT_START_TIME)) {
            feedInChunks(encryptor, payload, chunkSize);
            byte[] document = encryptor.finalizeCryptainer().toByteArray();
            return new byte[][] {document, payloadStream.toByteArray()};
        }
    }

    /**
     * A deterministic flightbox file, chunk by chunk, into an output recording its events; also checks that the
     * finished cryptainer is the tail, with the flightbox file suffix.
     */
    static FlightboxFiles.RecordingOutput encryptFlightboxFileDeterministically(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            byte[] payload,
            int chunkSize,
            long seed)
            throws FlightboxException, IOException {
        FlightboxFiles.RecordingOutput output = new FlightboxFiles.RecordingOutput();
        try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                profile, metadata, options, output, seed, FlightboxTestSupport.DEFAULT_START_TIME)) {
            feedInChunks(encryptor, payload, chunkSize);
            FinishedCryptainer cryptainer = encryptor.finalizeCryptainer();
            assertEquals(CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX, cryptainer.getCryptainerSuffix());
            assertArrayEquals(FlightboxFiles.split(output.toByteArray()).tail, cryptainer.toByteArray());
        }
        return output;
    }

    /** Feed a payload in chunks of {@code chunkSize} bytes from offsets of one array; 0 means one call. */
    static void feedInChunks(CryptainerEncryptor encryptor, byte[] payload, int chunkSize)
            throws FlightboxException, IOException {
        if (chunkSize == 0) {
            encryptor.encryptChunk(payload);
            return;
        }
        for (int offset = 0; offset < payload.length; offset += chunkSize) {
            encryptor.encryptChunk(payload, offset, Math.min(chunkSize, payload.length - offset));
        }
    }
}
