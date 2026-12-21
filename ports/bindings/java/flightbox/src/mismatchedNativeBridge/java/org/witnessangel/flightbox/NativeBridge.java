// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.nio.ByteBuffer;

/**
 * Tests only (task 3.3): the natives of the wrapper with one declaration that does not match the library, the length
 * of {@code encryptChunkFromArray} being a {@code long}. Put before the wrapper on a class path, it makes the loading
 * of the library fail with a {@code NoSuchMethodError} naming the method.
 */
final class NativeBridge {
    private NativeBridge() {}

    static native long loadProfile(
            byte[] profileCbor, int maxKeyCipherNestingDepth, int maxCborNestingDepth, int maxRsaModulusBits)
            throws FlightboxException;

    static native void releaseProfile(long profileHandle);

    static native long createEncryptor(
            long profileHandle,
            byte[] metadataCbor,
            int documentFormat,
            int payloadProcessingSliceSize,
            boolean offloaded)
            throws FlightboxException;

    static native long createFlightboxFileEncryptor(
            long profileHandle, byte[] metadataCbor, int documentFormat, int payloadProcessingSliceSize)
            throws FlightboxException;

    static native byte[] flightboxFileHead(long encryptorHandle) throws FlightboxException;

    static native byte[] encryptChunkFromArray(long encryptorHandle, byte[] chunk, int offset, long length)
            throws FlightboxException;

    static native byte[] encryptChunkFromDirectBuffer(long encryptorHandle, ByteBuffer chunk, int position, int length)
            throws FlightboxException;

    static native byte[] finalizeCryptainer(long encryptorHandle) throws FlightboxException;

    static native byte[] finishedCryptainer(long encryptorHandle) throws FlightboxException;

    static native void releaseEncryptor(long encryptorHandle);

    static native String statusName(int status);

    static native String statusDescription(int status);

    static native String cryptainerSuffix(int documentFormat);

    static native String offloadedPayloadSuffix();

    static native String flightboxFileSuffix();

    static native String temporaryFileSuffix();

    static native int[] defaultEncryptorLimits();

    static native int[] defaultEncryptorOptions();

    static native String buildInformation();
}
