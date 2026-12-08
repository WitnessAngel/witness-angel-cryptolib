// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/**
 * The error categories of the native layer, those of section 5.5 of the encryptor specification ("Error
 * categories"), with the status names and descriptions of the C and Rust libraries.
 */
public enum FlightboxStatus {
    /** An argument is invalid: a released handle, a negative value, a range outside its array. */
    INVALID_ARGUMENT(1, "WA_STATUS_INVALID_ARGUMENT", "invalid argument"),
    /** The device profile format is unsupported or missing. */
    UNSUPPORTED_FORMAT(2, "WA_STATUS_UNSUPPORTED_FORMAT", "unsupported or missing device profile format"),
    /** The WA-CBOR bytes of a profile or of metadata are invalid. */
    DECODING_ERROR(3, "WA_STATUS_DECODING_ERROR", "invalid WA-CBOR data"),
    /** The device profile, its cryptoconf or the metadata break a rule of the specification. */
    INVALID_PROFILE(4, "WA_STATUS_INVALID_PROFILE", "invalid device profile, cryptoconf or metadata"),
    /** A WA-CBOR item is outside the device subprofile. */
    UNSUPPORTED_TYPE(
            5,
            "WA_STATUS_UNSUPPORTED_TYPE",
            "unsupported WA-CBOR item (float, datetime, bignum, decimal, indefinite length, tag 55799 or integer"
                    + " outside int64)"),
    /** A feature is not supported, such as a document format not compiled in. */
    UNSUPPORTED_FEATURE(6, "WA_STATUS_UNSUPPORTED_FEATURE", "unsupported feature (e.g. a document format not compiled in)"),
    /** The cryptoconf asks for signatures, which a device encryptor does not make. */
    UNSUPPORTED_SIGNATURE(7, "WA_STATUS_UNSUPPORTED_SIGNATURE", "signatures are not supported by this encryptor"),
    /** An algorithm is not supported. */
    UNSUPPORTED_ALGORITHM(8, "WA_STATUS_UNSUPPORTED_ALGORITHM", "unsupported algorithm"),
    /** No public key entry of the profile matches a key cipher layer. */
    MISSING_PUBLIC_KEY(9, "WA_STATUS_MISSING_PUBLIC_KEY", "no public key entry matches a key cipher layer"),
    /** A public key violates its constraints. */
    KEY_CONSTRAINT_VIOLATION(10, "WA_STATUS_KEY_CONSTRAINT_VIOLATION", "a public key violates its constraints"),
    /** A structure is nested beyond a limit. */
    NESTING_TOO_DEEP(11, "WA_STATUS_NESTING_TOO_DEEP", "nesting too deep"),
    /** A buffer could not be allocated. */
    OUT_OF_MEMORY(12, "WA_STATUS_OUT_OF_MEMORY", "out of memory"),
    /** The random generator of the operating system failed. */
    RANDOMNESS_FAILURE(13, "WA_STATUS_RANDOMNESS_FAILURE", "the random generator failed"),
    /** The crypto backend failed. */
    CRYPTO_BACKEND_FAILURE(14, "WA_STATUS_CRYPTO_BACKEND_FAILURE", "the crypto backend failed"),
    /** An output sink failed. */
    SINK_WRITE_FAILURE(15, "WA_STATUS_SINK_WRITE_FAILURE", "an output sink failed"),
    /** The call was made on a closed, finished or failed encryptor, or on a closed profile. */
    WRONG_STATE(16, "WA_STATUS_WRONG_STATE", "call made in the wrong encryptor state"),
    /** An internal error, such as a caught panic of the native layer. */
    INTERNAL_ERROR(17, "WA_STATUS_INTERNAL_ERROR", "internal error");

    private final int code;
    private final String statusName;
    private final String description;

    FlightboxStatus(int code, String statusName, String description) {
        this.code = code;
        this.statusName = statusName;
        this.description = description;
    }

    /**
     * The status name of the C and Rust libraries.
     *
     * @return the name, such as {@code WA_STATUS_INVALID_PROFILE}
     */
    public String getStatusName() {
        return statusName;
    }

    /**
     * The description of the native layer.
     *
     * @return the description, such as {@code invalid device profile, cryptoconf or metadata}
     */
    public String getDescription() {
        return description;
    }

    /** The value of the C library's {@code wa_status_t}. */
    int getCode() {
        return code;
    }

    /** The status of a native value; an unknown value is an internal error. */
    static FlightboxStatus fromCode(int code) {
        for (FlightboxStatus status : values()) {
            if (status.code == code) {
                return status;
            }
        }
        return INTERNAL_ERROR;
    }
}
