// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/**
 * An error of the native layer: an invalid or unsupported device profile or metadata, a call in the wrong state, or
 * a failure of the encryptor.
 *
 * <p>Callers switch on {@link #getStatus()}. The message is the description, the status name and the location, as
 * the host tools print them: {@code invalid device profile, cryptoconf or metadata [WA_STATUS_INVALID_PROFILE] at
 * cryptoconf.keychain_uid}.
 */
public final class FlightboxException extends Exception {
    private static final long serialVersionUID = 1L;

    /** The error category. */
    private final FlightboxStatus status;

    /** The location of the faulty item, empty when there is none. */
    private final String errorLocation;

    /**
     * Built by the native layer (JNI edge), with a {@code wa_status_t} value and the location of the faulty item,
     * empty when there is none. Kept by the shrinker rules of the archive.
     */
    FlightboxException(int status, String location) {
        this(FlightboxStatus.fromCode(status), location);
    }

    FlightboxException(FlightboxStatus status, String location) {
        super(message(status, location));
        this.status = status;
        this.errorLocation = location;
    }

    private static String message(FlightboxStatus status, String location) {
        String message = status.getDescription() + " [" + status.getStatusName() + "]";
        return location.isEmpty() ? message : message + " at " + location;
    }

    /**
     * The error category.
     *
     * @return the status
     */
    public FlightboxStatus getStatus() {
        return status;
    }

    /**
     * The status name.
     *
     * @return the name, such as {@code WA_STATUS_INVALID_PROFILE}
     */
    public String getStatusName() {
        return status.getStatusName();
    }

    /**
     * The description of the native layer.
     *
     * @return the description of the status
     */
    public String getDescription() {
        return status.getDescription();
    }

    /**
     * The location of the faulty item of the device profile.
     *
     * @return the location, such as {@code cryptoconf.payload_cipher_layers[0]}, or an empty string when there is none
     */
    public String getErrorLocation() {
        return errorLocation;
    }

    static FlightboxException wrongState() {
        return new FlightboxException(FlightboxStatus.WRONG_STATE, "");
    }
}
