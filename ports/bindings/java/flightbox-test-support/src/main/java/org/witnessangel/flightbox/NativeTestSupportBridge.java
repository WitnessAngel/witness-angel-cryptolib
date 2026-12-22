// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import org.jspecify.annotations.Nullable;

/**
 * The test-support natives of {@code wa_flightbox_ffi}, registered by its {@code JNI_OnLoad} when the library is a
 * test-support build and this class is present (design D10, the table of "D10: the native methods"). With a release
 * library they are not bound, and calling one throws {@link UnsatisfiedLinkError}.
 */
final class NativeTestSupportBridge {
    private NativeTestSupportBridge() {}

    static native long createDeterministicEncryptor(
            long profileHandle,
            byte @Nullable [] metadataCbor,
            int documentFormat,
            int payloadProcessingSliceSize,
            boolean offloaded,
            long seed,
            long startTime)
            throws FlightboxException;

    static native long createDeterministicFlightboxFileEncryptor(
            long profileHandle,
            byte @Nullable [] metadataCbor,
            int documentFormat,
            int payloadProcessingSliceSize,
            long seed,
            long startTime)
            throws FlightboxException;

    static native void triggerPanic(long encryptorHandle) throws FlightboxException;

    static native long liveProfileCount();

    static native long liveEncryptorCount();

    static native int scratchBufferLength(long encryptorHandle) throws FlightboxException;

    static native boolean scratchBufferHoldsOnlyZeros(long encryptorHandle) throws FlightboxException;

    static native long randomCallCount(long encryptorHandle) throws FlightboxException;

    static native void checkMetadataDecoding(long profileHandle, byte[] metadataCbor) throws FlightboxException;
}
