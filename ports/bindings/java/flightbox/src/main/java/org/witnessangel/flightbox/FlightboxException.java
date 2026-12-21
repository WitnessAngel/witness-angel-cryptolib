// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/**
 * An error of the native layer: an invalid or unsupported device profile or metadata, a call in the wrong state, or
 * a failure of the encryptor.
 *
 * <p>Callers switch on {@link #getStatus()}. The message has the layout of the errors of every flightbox
 * implementation, {@code WA_STATUS_<NAME>: <description> (at <location>)}, the location part being left out when
 * there is none: {@code WA_STATUS_INVALID_PROFILE: invalid device profile, cryptoconf or metadata (at
 * cryptoconf.keychain_uid)}. An error of a stream given by the caller is not wrapped: its {@code IOException} is
 * thrown unchanged, so this exception has no cause nor detail text. The one exception is the creation of a flightbox
 * file encryptor ({@link CryptainerEncryptor#createFlightboxFile}), whose output fails before an encryptor exists: the
 * sink write failure status is then thrown, with the {@code IOException} of the output as its cause, and its message
 * as a detail after the description ({@code WA_STATUS_SINK_WRITE_FAILURE: <description>: <detail>}).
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

    /** An error wrapping its cause, whose message is the detail of this one. */
    FlightboxException(FlightboxStatus status, Throwable cause) {
        super(message(status, "") + ": " + detail(cause), cause);
        this.status = status;
        this.errorLocation = "";
    }

    private static String detail(Throwable cause) {
        String message = cause.getMessage();
        return message == null || message.isEmpty() ? cause.getClass().getName() : message;
    }

    private static String message(FlightboxStatus status, String location) {
        String message = status.getStatusName() + ": " + status.getDescription();
        return location.isEmpty() ? message : message + " (at " + location + ")";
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
