// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Limits and options as typed objects (design D6): checked here first, with the field in the error location, and
 * again by Rust.
 *
 * @module
 */

import { invalidArgument } from "./errors.js";
import type { MetadataMap } from "./metadata.js";

/** The limits of profile loading; omitted fields take the defaults of the Rust library. */
export interface FlightboxLimits {
    /** The deepest nesting of key cipher layers accepted, 1 to 64 (default 8). */
    keyCipherNestingDepth?: number;
    /** The deepest CBOR item nesting accepted, for profiles and metadata, 8 to 64 (default 64). */
    cborNestingDepth?: number;
    /** The largest RSA modulus accepted, in bits, a multiple of 8 from 2048 to 8192 (default 4096). */
    rsaModulusMaxBits?: number;
}

/** The document format of a cryptainer: Extended JSON or WA-CBOR. */
export type DocumentFormat = "json" | "cbor";

/** Where the payload ciphertext goes: inside the cryptainer, or returned chunk by chunk for a separate file. */
export type CiphertextLocation = "inline" | "offloaded";

/** The options of an encryptor; omitted fields take the defaults of the Rust library. */
export interface EncryptorOptions {
    /** The document format of the cryptainer (default `"json"`, Extended JSON). */
    documentFormat?: DocumentFormat;
    /** The payload ciphertext location (default `"inline"`). */
    ciphertextLocation?: CiphertextLocation;
    /** The payload processing slice size in bytes, a positive multiple of 16 (default 4096). */
    payloadProcessingSliceSize?: number;
    /** The cryptainer metadata as a value tree; exclusive with `metadataCbor`. */
    metadata?: MetadataMap;
    /** The cryptainer metadata as WA-CBOR bytes, a map; exclusive with `metadata`. */
    metadataCbor?: Uint8Array;
}

/** Limits with every field set. */
export interface CheckedLimits {
    keyCipherNestingDepth: number;
    cborNestingDepth: number;
    rsaModulusMaxBits: number;
}

/** Options with every field set. */
export interface CheckedOptions {
    documentFormat: DocumentFormat;
    offloaded: boolean;
    payloadProcessingSliceSize: number;
    metadata: MetadataMap | undefined;
    metadataCbor: Uint8Array | undefined;
}

/** The defaults of the Rust library. */
export const DEFAULT_LIMITS: Readonly<CheckedLimits> = Object.freeze({
    keyCipherNestingDepth: 8,
    cborNestingDepth: 64,
    rsaModulusMaxBits: 4096,
});

/** The default payload processing slice size of the Rust library. */
export const DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE = 4096;

const UINT32_MAX = 0xffff_ffff;

function describe(value: unknown): string {
    if (value === null) {
        return "null";
    }
    if (typeof value === "string") {
        return `the string ${JSON.stringify(value)}`;
    }
    if (typeof value === "number" || typeof value === "bigint" || typeof value === "boolean") {
        return `${typeof value} ${String(value)}`;
    }
    return typeof value;
}

/** Whether `value` is an object holding options (not null, not an array). */
function isOptionObject(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkInteger(
    container: Record<string, unknown>,
    field: string,
    location: string,
    defaultValue: number,
    minimum: number,
    maximum: number,
    multipleOf = 1,
): number {
    const value = container[field];
    if (value === undefined) {
        return defaultValue;
    }
    if (typeof value !== "number" || !Number.isInteger(value)) {
        throw invalidArgument(location, `an integer is expected, not ${describe(value)}`);
    }
    if (value < minimum || value > maximum || value % multipleOf !== 0) {
        const multiple = multipleOf === 1 ? "" : `, a multiple of ${multipleOf}`;
        throw invalidArgument(location, `${value} is outside ${minimum} to ${maximum}${multiple}`);
    }
    return value;
}

/** Check `limits`, an optional object. */
export function checkLimits(limits: unknown): CheckedLimits {
    if (limits === undefined) {
        return { ...DEFAULT_LIMITS };
    }
    if (!isOptionObject(limits)) {
        throw invalidArgument("limits", `an object is expected, not ${describe(limits)}`);
    }
    return {
        keyCipherNestingDepth: checkInteger(
            limits, "keyCipherNestingDepth", "limits.keyCipherNestingDepth", DEFAULT_LIMITS.keyCipherNestingDepth, 1, 64,
        ),
        cborNestingDepth: checkInteger(
            limits, "cborNestingDepth", "limits.cborNestingDepth", DEFAULT_LIMITS.cborNestingDepth, 8, 64,
        ),
        rsaModulusMaxBits: checkInteger(
            limits, "rsaModulusMaxBits", "limits.rsaModulusMaxBits", DEFAULT_LIMITS.rsaModulusMaxBits, 2048, 8192, 8,
        ),
    };
}

function checkChoice<T extends string>(
    container: Record<string, unknown>,
    field: string,
    location: string,
    choices: readonly T[],
    defaultValue: T,
): T {
    const value = container[field];
    if (value === undefined) {
        return defaultValue;
    }
    if (typeof value !== "string" || !(choices as readonly string[]).includes(value)) {
        throw invalidArgument(
            location, `one of ${choices.map((choice) => JSON.stringify(choice)).join(", ")} is expected, not ${describe(value)}`,
        );
    }
    return value as T;
}

/** Check `options`, an optional object; `allowLocation` is false for the one-call helper, always inline. */
export function checkOptions(options: unknown, allowLocation = true): CheckedOptions {
    if (options === undefined) {
        options = {};
    }
    if (!isOptionObject(options)) {
        throw invalidArgument("options", `an object is expected, not ${describe(options)}`);
    }
    if (!allowLocation && options["ciphertextLocation"] !== undefined) {
        throw invalidArgument("options.ciphertextLocation", "the one-call helper always creates an inline cryptainer");
    }
    const documentFormat = checkChoice(options, "documentFormat", "options.documentFormat", ["json", "cbor"], "json");
    const location = checkChoice(
        options, "ciphertextLocation", "options.ciphertextLocation", ["inline", "offloaded"], "inline",
    );
    const payloadProcessingSliceSize = checkInteger(
        options,
        "payloadProcessingSliceSize",
        "options.payloadProcessingSliceSize",
        DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE,
        16,
        UINT32_MAX - (UINT32_MAX % 16),
        16,
    );
    const metadata = options["metadata"];
    const metadataCbor = options["metadataCbor"];
    if (metadata !== undefined && metadataCbor !== undefined) {
        throw invalidArgument("options.metadataCbor", "metadata and metadataCbor are exclusive");
    }
    if (metadataCbor !== undefined && !(metadataCbor instanceof Uint8Array)) {
        throw invalidArgument("options.metadataCbor", `a Uint8Array is expected, not ${describe(metadataCbor)}`);
    }
    return {
        documentFormat,
        offloaded: location === "offloaded",
        payloadProcessingSliceSize,
        metadata: metadata as MetadataMap | undefined,
        metadataCbor,
    };
}
