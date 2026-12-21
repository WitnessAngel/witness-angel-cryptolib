// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Limits and options as typed objects (design D6): checked here first, with the field in the error location, and
 * again by Rust.
 *
 * @module
 */

import { FlightboxError, invalidArgument } from "./errors.js";

/** The limits of profile loading; omitted fields take the defaults of the Rust library. */
export interface EncryptorLimits {
    /** The deepest nesting of key cipher layers accepted, 1 to 64 (default 8). */
    maxKeyCipherNestingDepth?: number;
    /** The deepest CBOR item nesting accepted, for profiles and metadata, 8 to 64 (default 64). */
    maxCborNestingDepth?: number;
    /** The largest RSA modulus accepted, in bits, a multiple of 8 from 2048 to 8192 (default 4096). */
    maxRsaModulusBits?: number;
}

/** The document format of a cryptainer: Extended JSON or WA-CBOR. */
export type DocumentFormat = "json" | "cbor";

/**
 * The options of an encryptor; omitted fields take the defaults of the Rust library. The ciphertext location is
 * chosen by the creation call (`createInline`, `createOffloaded` or `createFlightboxFile`), and the metadata is an
 * argument of its own.
 */
export interface EncryptorOptions {
    /**
     * The document format of the cryptainer (default `"json"`, Extended JSON). A flightbox file is always WA-CBOR:
     * `"cbor"` or nothing, `"json"` being refused.
     */
    documentFormat?: DocumentFormat;
    /** The payload processing slice size in bytes, a positive multiple of 16 (default 4096). */
    payloadProcessingSliceSize?: number;
}

/** Limits with every field set. */
export type CheckedLimits = Required<EncryptorLimits>;

/** Options with every field set. */
export type CheckedOptions = Required<EncryptorOptions>;

/** The defaults of the Rust library. */
export const DEFAULT_ENCRYPTOR_LIMITS: Readonly<CheckedLimits> = Object.freeze({
    maxKeyCipherNestingDepth: 8,
    maxCborNestingDepth: 64,
    maxRsaModulusBits: 4096,
});

/** The largest CBOR nesting depth of WA-CBOR documents, the upper bound of `maxCborNestingDepth`. */
export const WA_CBOR_MAXIMUM_NESTING_DEPTH = 64;

/** The default payload processing slice size of the Rust library. */
export const DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE = 4096;

const UINT32_MAX = 0xffff_ffff;

// The accessors of %TypedArray%.prototype, taken once: they read the internal slots of the array, which neither a
// subclass nor a Proxy can override (review of 2026-11-23)
const TYPED_ARRAY_PROTOTYPE = Object.getPrototypeOf(Uint8Array.prototype) as object;

function intrinsicGetter(name: string | symbol): (this: unknown) => unknown {
    return Object.getOwnPropertyDescriptor(TYPED_ARRAY_PROTOTYPE, name)!.get! as (this: unknown) => unknown;
}

const typedArrayName = intrinsicGetter(Symbol.toStringTag);
const typedArrayBuffer = intrinsicGetter("buffer");
const typedArrayByteOffset = intrinsicGetter("byteOffset");
const typedArrayLength = intrinsicGetter("length");

/** @internal Whether `value` is a genuine `Uint8Array` (of any realm), not a Proxy, another view or a lookalike. */
export function isGenuineUint8Array(value: unknown): value is Uint8Array {
    // The getter gives undefined for any value without the internal slots of a typed array
    return typedArrayName.call(value) === "Uint8Array";
}

/**
 * @internal A plain `Uint8Array` of this realm over the bytes that `value` views, from the internal slots of the
 * array: what crosses into the module, so that an overridden `length`, `subarray` or `buffer`, or a Proxy, cannot
 * make the module read other bytes or throw where an exception would terminate the instance. The invalid-argument
 * error for anything else, and for an array whose buffer was detached (transferred).
 */
export function plainUint8Array(value: unknown, location: string, what: string): Uint8Array {
    if (!isGenuineUint8Array(value)) {
        throw invalidArgument(location, `${what} is expected as a Uint8Array`);
    }
    const buffer = typedArrayBuffer.call(value) as ArrayBufferLike & { readonly detached?: boolean };
    if (buffer.detached === true) {
        throw invalidArgument(location, `the buffer of ${what} is detached (transferred)`);
    }
    try {
        return new Uint8Array(buffer, typedArrayByteOffset.call(value) as number, typedArrayLength.call(value) as number);
    } catch (error) {
        // A detached buffer, where `ArrayBuffer.prototype.detached` is missing
        throw new FlightboxError("INVALID_ARGUMENT", { location, detail: `${what} cannot be read`, cause: error });
    }
}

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
        return { ...DEFAULT_ENCRYPTOR_LIMITS };
    }
    if (!isOptionObject(limits)) {
        throw invalidArgument("limits", `an object is expected, not ${describe(limits)}`);
    }
    return {
        maxKeyCipherNestingDepth: checkInteger(
            limits,
            "maxKeyCipherNestingDepth",
            "limits.maxKeyCipherNestingDepth",
            DEFAULT_ENCRYPTOR_LIMITS.maxKeyCipherNestingDepth,
            1,
            64,
        ),
        maxCborNestingDepth: checkInteger(
            limits,
            "maxCborNestingDepth",
            "limits.maxCborNestingDepth",
            DEFAULT_ENCRYPTOR_LIMITS.maxCborNestingDepth,
            8,
            WA_CBOR_MAXIMUM_NESTING_DEPTH,
        ),
        maxRsaModulusBits: checkInteger(
            limits,
            "maxRsaModulusBits",
            "limits.maxRsaModulusBits",
            DEFAULT_ENCRYPTOR_LIMITS.maxRsaModulusBits,
            2048,
            8192,
            8,
        ),
    };
}

function checkChoice<T extends string>(value: unknown, location: string, choices: readonly T[], defaultValue: T): T {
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

/** The options of former releases, refused with what replaces them (spec "Location options removed"). */
const RETIRED_OPTIONS: Readonly<Record<string, string>> = Object.freeze({
    ciphertextLocation: "the ciphertext location is chosen by createInline or createOffloaded",
    metadata: "the metadata is the argument after the profile, a CryptainerMetadata",
    metadataCbor: "the metadata is the argument after the profile, CryptainerMetadata.fromWaCbor(bytes)",
});

/**
 * Check `options`, an optional object, reading each field once (a getter could give another value at a second
 * reading). `defaultDocumentFormat` is the document format when the field is omitted: `"json"`, the default of the
 * Rust library, except for a flightbox file, whose documents are WA-CBOR.
 */
export function checkOptions(options: unknown, defaultDocumentFormat: DocumentFormat = "json"): CheckedOptions {
    if (options === undefined) {
        options = {};
    }
    if (!isOptionObject(options)) {
        throw invalidArgument("options", `an object is expected, not ${describe(options)}`);
    }
    for (const [field, replacement] of Object.entries(RETIRED_OPTIONS)) {
        if (field in options) {
            throw invalidArgument(`options.${field}`, `this option was removed: ${replacement}`);
        }
    }
    const documentFormat = checkChoice(
        options["documentFormat"], "options.documentFormat", ["json", "cbor"], defaultDocumentFormat,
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
    return { documentFormat, payloadProcessingSliceSize };
}
