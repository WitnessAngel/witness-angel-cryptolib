// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.OutputStream;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Test builds only: entry points over the test-support natives, for the tests and the host tools. The deterministic
 * generator makes the outputs of the Rust test driver for the same seed and start time.
 */
public final class FlightboxTestSupport {
    /** The start time of the Rust test driver, in ten-thousandths of a second since the Unix epoch. */
    public static final long DEFAULT_START_TIME = 17_672_256_000_000L;

    private FlightboxTestSupport() {}

    /**
     * The build information of the wrapper and its native library, as {@link FlightboxLibrary#getBuildInformation()}
     * gives it, for the test drivers: {@link BuildInformation#isTestSupport()} tells whether the test-support natives
     * are bound.
     */
    public static BuildInformation buildInformation() {
        return FlightboxLibrary.getBuildInformation();
    }

    /** Whether the native library is a test-support build, whose test-support natives are bound. */
    public static boolean isTestSupportBuild() {
        return FlightboxLibrary.getBuildInformation().isTestSupport();
    }

    /** An encryptor with an inline payload ciphertext, drawing from the deterministic generator. */
    public static CryptainerEncryptor createDeterministicInline(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            long seed,
            long startTime)
            throws FlightboxException {
        return CryptainerEncryptor.create(profile, metadata, options, null, deterministicCreation(seed, startTime));
    }

    /** An encryptor with an offloaded payload ciphertext, drawing from the deterministic generator. */
    public static CryptainerEncryptor createDeterministicOffloaded(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            OutputStream payloadStream,
            long seed,
            long startTime)
            throws FlightboxException {
        Objects.requireNonNull(payloadStream, "payloadStream");
        return CryptainerEncryptor.create(
                profile, metadata, options, payloadStream, deterministicCreation(seed, startTime));
    }

    /**
     * An encryptor writing a flightbox file to {@code output}, drawing from the deterministic generator: the file of
     * the Rust test driver's {@code --output-flightbox} for the same seed and start time.
     */
    public static CryptainerEncryptor createDeterministicFlightboxFile(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            FlightboxFileOutput output,
            long seed,
            long startTime)
            throws FlightboxException {
        return CryptainerEncryptor.createFlightboxFile(
                profile,
                metadata,
                options,
                output,
                (profileHandle, metadataCbor, documentFormat, payloadProcessingSliceSize) ->
                        NativeTestSupportBridge.createDeterministicFlightboxFileEncryptor(
                                profileHandle, metadataCbor, documentFormat, payloadProcessingSliceSize, seed,
                                startTime));
    }

    private static CryptainerEncryptor.NativeCreation deterministicCreation(long seed, long startTime) {
        return (profileHandle, metadataCbor, documentFormat, payloadProcessingSliceSize, offloaded) ->
                NativeTestSupportBridge.createDeterministicEncryptor(
                        profileHandle, metadataCbor, documentFormat, payloadProcessingSliceSize, offloaded, seed,
                        startTime);
    }

    /** The number of native profiles not released yet, in the whole process. */
    public static long liveProfileCount() {
        NativeLibraryLoader.ensureLoaded();
        return NativeTestSupportBridge.liveProfileCount();
    }

    /** The number of native encryptors not released yet, in the whole process. */
    public static long liveEncryptorCount() {
        NativeLibraryLoader.ensureLoaded();
        return NativeTestSupportBridge.liveEncryptorCount();
    }

    /** The length of the scratch buffer of an encryptor: 0 before its first copied chunk. */
    public static int scratchBufferLength(CryptainerEncryptor encryptor) throws FlightboxException {
        return encryptor.withHandle(NativeTestSupportBridge::scratchBufferLength);
    }

    /** Whether the whole scratch buffer of an encryptor holds only zeros. */
    public static boolean scratchBufferHoldsOnlyZeros(CryptainerEncryptor encryptor) throws FlightboxException {
        return encryptor.withHandle(NativeTestSupportBridge::scratchBufferHoldsOnlyZeros);
    }

    /**
     * The number of calls to the deterministic random generator made by the creation of an encryptor of {@code
     * createDeterministic*}, which makes every random draw of the encryption: the {@code random_call_count} of the
     * test drivers for the same arguments, unchanged by the chunk calls. It is 0 for an encryptor created with the
     * operating system randomness. A finished, closed or failed encryptor, whose native encryptor is released, gives the
     * wrong-state error: read the count before finalization.
     */
    public static long randomCallCount(CryptainerEncryptor encryptor) throws FlightboxException {
        return encryptor.withHandle(NativeTestSupportBridge::randomCallCount);
    }

    /** Make the native layer panic while it holds the lock of the encryptor, which then refuses every call. */
    public static void triggerPanic(CryptainerEncryptor encryptor) throws FlightboxException {
        encryptor.withHandle(handle -> {
            NativeTestSupportBridge.triggerPanic(handle);
            return null;
        });
    }

    /**
     * Decode metadata as a creation from {@code profile} would, without creating anything: a decoding failure is
     * thrown, and a refusal by the library at creation is not checked.
     */
    public static void checkMetadataDecoding(DeviceProfile profile, byte[] metadataCbor) throws FlightboxException {
        Objects.requireNonNull(metadataCbor, "metadataCbor");
        profile.withHandle(handle -> {
            NativeTestSupportBridge.checkMetadataDecoding(handle, metadataCbor);
            return null;
        });
    }
}
