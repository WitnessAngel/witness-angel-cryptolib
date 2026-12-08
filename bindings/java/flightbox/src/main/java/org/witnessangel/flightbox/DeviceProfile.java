// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.Objects;

/**
 * A device profile, loaded and validated by the native layer from its WA-CBOR bytes: the cryptoconf and the public
 * keys of the trustees, which every cryptainer of an encryptor created from it uses.
 *
 * <p>A profile is immutable and safe to share between threads. {@link #close()} releases its native object;
 * encryptors created from it do not need it anymore. A profile dropped without closing is released after garbage
 * collection, at a later creation of a profile or encryptor.
 */
public final class DeviceProfile implements AutoCloseable {
    private final NativeObjectReference nativeObject;
    private final EncryptorLimits limits;

    private DeviceProfile(long handle, EncryptorLimits limits) {
        this.nativeObject = NativeObjectReference.track(this, handle, NativeObjectReference.Kind.PROFILE);
        this.limits = limits;
    }

    /**
     * Load a device profile with the default limits.
     *
     * @param profileCbor the WA-CBOR bytes of the profile
     * @return the profile
     * @throws FlightboxException when the profile is invalid or unsupported, with the location of the faulty item
     */
    public static DeviceProfile load(byte[] profileCbor) throws FlightboxException {
        return load(profileCbor, EncryptorLimits.defaults());
    }

    /**
     * Load a device profile with the given limits, which also apply to the metadata of its encryptors.
     *
     * @param profileCbor the WA-CBOR bytes of the profile
     * @param limits the limits
     * @return the profile
     * @throws FlightboxException when the profile is invalid or unsupported, with the location of the faulty item,
     *     or when a limit is out of range (invalid-argument status)
     */
    public static DeviceProfile load(byte[] profileCbor, EncryptorLimits limits) throws FlightboxException {
        Objects.requireNonNull(profileCbor, "profileCbor");
        Objects.requireNonNull(limits, "limits");
        NativeLibraryLoader.ensureLoaded();
        NativeObjectReference.releaseCollectedObjects();
        long handle = NativeBridge.loadProfile(
                profileCbor,
                limits.getMaxKeyCipherNestingDepth(),
                limits.getMaxCborNestingDepth(),
                limits.getMaxRsaModulusBits());
        return new DeviceProfile(handle, limits);
    }

    /**
     * The limits the profile was loaded with.
     *
     * @return the limits
     */
    public EncryptorLimits getLimits() {
        return limits;
    }

    /**
     * Whether {@link #close()} was called.
     *
     * @return true once closed
     */
    public synchronized boolean isClosed() {
        return nativeObject.handle() == 0;
    }

    /** Release the native profile. Any number of calls, in any state; encryptors created from it keep working. */
    @Override
    public synchronized void close() {
        nativeObject.release();
    }

    /** Run a native call with the handle, under the lock that {@link #close()} takes. */
    synchronized <T> T withHandle(HandleCall<T> call) throws FlightboxException {
        long handle = nativeObject.handle();
        if (handle == 0) {
            throw FlightboxException.wrongState();
        }
        return call.call(handle);
    }

    /** A native call taking a handle. */
    interface HandleCall<T> {
        T call(long handle) throws FlightboxException;
    }
}
