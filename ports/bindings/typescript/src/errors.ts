// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The error class of the package (design D6): one class, whose `kind` is the category of the Rust library.
 *
 * @module
 */

import { FLIGHTBOX_ERROR_DESCRIPTIONS, FLIGHTBOX_ERROR_KINDS, type FlightboxErrorKind } from "./error_kinds.js";

export { FLIGHTBOX_ERROR_KINDS, type FlightboxErrorKind };

/** The status name of a category, as printed by the C and Rust host tools. */
export type FlightboxStatusName = `WA_STATUS_${FlightboxErrorKind}`;

/** What a {@link FlightboxError} is built from, besides its category. */
export interface FlightboxErrorDetails {
    /** The location of the fault in a device profile, in metadata or in the options; empty when there is none. */
    location?: string;
    /** A precision appended to the message. */
    detail?: string;
    /** The error that caused this one, kept as `cause`. */
    cause?: unknown;
    /** Whether the WebAssembly instance of the realm is terminated (design D6, "Termination"). */
    instanceTerminated?: boolean;
}

/**
 * Every error thrown by the package. Its `message` has the layout common to every flightbox implementation,
 * `WA_STATUS_<NAME>: <description> (at <location>): <detail>`, the location and the detail parts being left out when
 * empty.
 */
export class FlightboxError extends Error {
    /** The category, the status name without its `WA_STATUS_` prefix. */
    readonly kind: FlightboxErrorKind;
    /** The full status name, such as `WA_STATUS_MISSING_PUBLIC_KEY`. */
    readonly statusName: FlightboxStatusName;
    /** The description of the category, from the Rust library. */
    readonly description: string;
    /** The location of the fault, such as `cryptoconf.payload_cipher_layers[0]` or `metadata.sensors[2]`. */
    readonly location: string;
    /** True when the instance trapped: nothing of the package works in this realm afterwards. */
    readonly instanceTerminated: boolean;

    constructor(kind: FlightboxErrorKind, details: FlightboxErrorDetails = {}) {
        const statusName: FlightboxStatusName = `WA_STATUS_${kind}`;
        const description = FLIGHTBOX_ERROR_DESCRIPTIONS[kind];
        const location = details.location ?? "";
        // The layout common to every flightbox implementation: WA_STATUS_<NAME>: <description> (at <location>): <detail>
        let message = `${statusName}: ${description}`;
        if (location !== "") {
            message += ` (at ${location})`;
        }
        if (details.detail !== undefined && details.detail !== "") {
            message += `: ${details.detail}`;
        }
        super(message, details.cause === undefined ? undefined : { cause: details.cause });
        this.name = "FlightboxError";
        this.kind = kind;
        this.statusName = statusName;
        this.description = description;
        this.location = location;
        this.instanceTerminated = details.instanceTerminated ?? false;
    }
}

/** Whether `name` is a category name of this build. */
export function isFlightboxErrorKind(name: string): name is FlightboxErrorKind {
    return (FLIGHTBOX_ERROR_KINDS as readonly string[]).includes(name);
}

/** The invalid-argument error for the option or argument at `location`. */
export function invalidArgument(location: string, detail: string): FlightboxError {
    return new FlightboxError("INVALID_ARGUMENT", { location, detail });
}

/** The same error with a location, for errors of the module raised without one (metadata builder calls). */
export function withLocation(error: unknown, location: string): unknown {
    if (error instanceof FlightboxError && error.location === "" && !error.instanceTerminated) {
        return new FlightboxError(error.kind, { location, cause: error.cause });
    }
    return error;
}
