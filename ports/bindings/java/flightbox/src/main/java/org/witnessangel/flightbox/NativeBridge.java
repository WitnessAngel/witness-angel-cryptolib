// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.nio.ByteBuffer;
import org.jspecify.annotations.Nullable;

/**
 * The natives of the JNI edge of {@code wa_flightbox_ffi}, registered by its {@code JNI_OnLoad} with {@code
 * RegisterNatives} (design D10, the table of "D10: the native methods"): a declaration that does not match makes the
 * loading of the library fail.
 *
 * <p>Handles are those of the native objects, 0 meaning none. Byte outputs are new arrays, or null when empty. Errors
 * are thrown as {@link FlightboxException}. Callers call {@link NativeLibraryLoader#ensureLoaded()} first, and never
 * release a handle while a call on it runs.
 */
final class NativeBridge {
    private NativeBridge() {}

    static native long loadProfile(
            byte[] profileCbor, int maxKeyCipherNestingDepth, int maxCborNestingDepth, int maxRsaModulusBits)
            throws FlightboxException;

    static native void releaseProfile(long profileHandle);

    static native long createEncryptor(
            long profileHandle,
            byte @Nullable [] metadataCbor,
            int documentFormat,
            int payloadProcessingSliceSize,
            boolean offloaded)
            throws FlightboxException;

    static native long createFlightboxFileEncryptor(
            long profileHandle, byte @Nullable [] metadataCbor, int documentFormat, int payloadProcessingSliceSize)
            throws FlightboxException;

    static native byte @Nullable [] flightboxFileHead(long encryptorHandle) throws FlightboxException;

    static native byte @Nullable [] encryptChunkFromArray(long encryptorHandle, byte[] chunk, int offset, int length)
            throws FlightboxException;

    static native byte @Nullable [] encryptChunkFromDirectBuffer(
            long encryptorHandle, ByteBuffer chunk, int position, int length) throws FlightboxException;

    static native byte @Nullable [] finalizeCryptainer(long encryptorHandle) throws FlightboxException;

    static native byte @Nullable [] finishedCryptainer(long encryptorHandle) throws FlightboxException;

    static native void releaseEncryptor(long encryptorHandle);

    static native @Nullable String statusName(int status);

    static native @Nullable String statusDescription(int status);

    static native @Nullable String cryptainerSuffix(int documentFormat);

    static native String offloadedPayloadSuffix();

    static native String flightboxFileSuffix();

    static native String temporaryFileSuffix();

    static native int[] defaultEncryptorLimits();

    static native int[] defaultEncryptorOptions();

    static native String buildInformation();
}
