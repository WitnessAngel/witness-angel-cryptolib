// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Metadata as JavaScript values (design D6), converted once into a {@link CryptainerMetadata}: the tree is walked
 * here and built in Rust by `WasmMetadataBuilder`, which encodes it in WA-CBOR. This layer checks types and shapes
 * only; the encoding, the key order, duplicate keys and the Extended JSON keyword rule stay in Rust.
 *
 * @module
 */

import { WasmMetadataBuilder } from "./wa_flightbox_wasm.js";
import { FlightboxError, invalidArgument, withLocation } from "./errors.js";
import { WA_CBOR_MAXIMUM_NESTING_DEPTH, isGenuineUint8Array, plainUint8Array } from "./options.js";
import { callModule, enterModule, releaseModuleObject } from "./runtime.js";

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** A UUID metadata value (a CBOR tag 37 in WA-CBOR, `$uuid` in Extended JSON). */
export class FlightboxUuid {
    readonly #bytes: Uint8Array;

    private constructor(bytes: Uint8Array) {
        this.#bytes = bytes;
    }

    /** The UUID of its canonical text form, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, in any letter case. */
    static fromString(text: string): FlightboxUuid {
        if (typeof text !== "string" || !UUID_PATTERN.test(text)) {
            throw invalidArgument("uuid", "a UUID in the form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx is expected");
        }
        const hex = text.replaceAll("-", "");
        const bytes = new Uint8Array(16);
        for (let index = 0; index < 16; index++) {
            bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
        }
        return new FlightboxUuid(bytes);
    }

    /** The UUID of 16 bytes in network order, copied. */
    static fromBytes(bytes: Uint8Array): FlightboxUuid {
        const plainBytes = isGenuineUint8Array(bytes) ? plainUint8Array(bytes, "uuid", "the UUID") : undefined;
        if (plainBytes === undefined || plainBytes.length !== 16) {
            throw invalidArgument("uuid", "a Uint8Array of 16 bytes is expected");
        }
        return new FlightboxUuid(plainBytes.slice());
    }

    /** A copy of the 16 bytes, in network order. */
    toBytes(): Uint8Array {
        return Uint8Array.from(this.#bytes);
    }

    /** The canonical lowercase text form. */
    toString(): string {
        const hex = Array.from(this.#bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    }

    /** The text form, for `JSON.stringify`. */
    toJSON(): string {
        return this.toString();
    }
}

/** A value of a metadata tree. */
export type MetadataValue =
    | null
    | boolean
    | number
    | bigint
    | string
    | Uint8Array
    | FlightboxUuid
    | readonly MetadataValue[]
    | MetadataMap;

/** A metadata map: a `Map` with string keys, or a plain object. */
export type MetadataMap = ReadonlyMap<string, MetadataValue> | { readonly [key: string]: MetadataValue };

const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;
const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function childPath(path: string, key: string): string {
    return IDENTIFIER.test(key) ? `${path}.${key}` : `${path}[${JSON.stringify(key)}]`;
}

/** Whether `text` holds a lone surrogate (`String.prototype.isWellFormed` is missing before Safari 16.4). */
function hasLoneSurrogate(text: string): boolean {
    for (let index = 0; index < text.length; index++) {
        const unit = text.charCodeAt(index);
        if (unit >= 0xd800 && unit <= 0xdbff) {
            const next = index + 1 < text.length ? text.charCodeAt(index + 1) : 0;
            if (next >= 0xdc00 && next <= 0xdfff) {
                index++;
                continue;
            }
            return true;
        }
        if (unit >= 0xdc00 && unit <= 0xdfff) {
            return true;
        }
    }
    return false;
}

function unsupportedType(path: string, detail: string): FlightboxError {
    return new FlightboxError("UNSUPPORTED_TYPE", { location: path, detail });
}

function isPlainObject(value: object): boolean {
    const prototype: unknown = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}

/** Drive `builder` over a metadata tree. */
class MetadataWalk {
    readonly #builder: WasmMetadataBuilder;
    readonly #maximumDepth: number;

    constructor(builder: WasmMetadataBuilder, maximumDepth: number) {
        this.#builder = builder;
        this.#maximumDepth = maximumDepth;
    }

    #call(path: string, operation: (builder: WasmMetadataBuilder) => void): void {
        try {
            callModule(() => operation(this.#builder));
        } catch (error) {
            throw withLocation(error, path);
        }
    }

    #enterContainer(path: string, depth: number): void {
        if (depth > this.#maximumDepth) {
            throw new FlightboxError("NESTING_TOO_DEEP", {
                location: path,
                detail: `metadata nests at most ${this.#maximumDepth} maps and arrays under these limits`,
            });
        }
    }

    #key(key: string, path: string): void {
        if (hasLoneSurrogate(key)) {
            throw invalidArgument(path, "the key holds a lone surrogate");
        }
        this.#call(path, (builder) => builder.key(key));
    }

    #map(entries: [string, unknown][], path: string, depth: number): void {
        this.#enterContainer(path, depth);
        this.#call(path, (builder) => builder.begin_map(entries.length));
        for (const [key, value] of entries) {
            const valuePath = childPath(path, key);
            this.#key(key, valuePath);
            this.value(value, valuePath, depth + 1);
        }
        this.#call(path, (builder) => builder.end());
    }

    value(value: unknown, path: string, depth: number): void {
        switch (typeof value) {
            case "boolean":
                this.#call(path, (builder) => builder.boolean(value));
                return;
            case "number":
                if (!Number.isSafeInteger(value)) {
                    throw unsupportedType(path, `${value} is not a safe integer: give a bigint, or text`);
                }
                this.#call(path, (builder) => builder.integer(BigInt(value)));
                return;
            case "bigint":
                if (value < INT64_MIN || value > INT64_MAX) {
                    throw unsupportedType(path, "the bigint is outside the signed 64-bit range");
                }
                this.#call(path, (builder) => builder.integer(value));
                return;
            case "string":
                if (hasLoneSurrogate(value)) {
                    throw invalidArgument(path, "the string holds a lone surrogate");
                }
                this.#call(path, (builder) => builder.text(value));
                return;
            case "object":
                break;
            default:
                throw unsupportedType(path, `${typeof value} values cannot be metadata`);
        }
        if (value === null) {
            this.#call(path, (builder) => builder.null());
            return;
        }
        if (value instanceof Uint8Array || isGenuineUint8Array(value)) {
            const bytes = plainUint8Array(value, path, "a byte string");
            this.#call(path, (builder) => builder.bytes(bytes));
            return;
        }
        if (value instanceof FlightboxUuid) {
            const bytes = value.toBytes();
            this.#call(path, (builder) => builder.uuid(bytes));
            return;
        }
        if (Array.isArray(value)) {
            this.#enterContainer(path, depth);
            const items: readonly unknown[] = value;
            if (Object.keys(items).length !== items.length) {
                throw invalidArgument(path, "arrays with holes or extra properties cannot be metadata");
            }
            this.#call(path, (builder) => builder.begin_array(items.length));
            items.forEach((item, index) => this.value(item, `${path}[${index}]`, depth + 1));
            this.#call(path, (builder) => builder.end());
            return;
        }
        if (value instanceof Map) {
            this.#enterContainer(path, depth);
            const entries: [string, unknown][] = [];
            for (const [key, item] of value as Map<unknown, unknown>) {
                if (typeof key !== "string") {
                    throw invalidArgument(path, `Map keys must be strings, not ${key === null ? "null" : typeof key}`);
                }
                entries.push([key, item]);
            }
            this.#map(entries, path, depth);
            return;
        }
        if (isPlainObject(value)) {
            this.#enterContainer(path, depth);
            if (Object.getOwnPropertySymbols(value).length > 0) {
                throw invalidArgument(path, "symbol keys cannot be metadata");
            }
            const record = value as Record<string, unknown>;
            this.#map(Object.keys(record).map((key) => [key, record[key]]), path, depth);
            return;
        }
        const name = (value as { constructor?: { name?: unknown } }).constructor?.name;
        throw unsupportedType(path, `${typeof name === "string" ? name : "this object"} values cannot be metadata`);
    }
}

// Metadata nests one level below the top of the cryptainer: at most one level less than WA-CBOR documents. The
// nesting limit of the profile is applied by the Rust library when an encryptor is created.
const MAXIMUM_METADATA_DEPTH = WA_CBOR_MAXIMUM_NESTING_DEPTH - 1;

/** The checked WA-CBOR bytes of what `fill` gave to a new builder, the errors of the builder located at `metadata`. */
function encodeWithBuilder(fill: (builder: WasmMetadataBuilder) => void): Uint8Array {
    enterModule();
    const builder = callModule(() => new WasmMetadataBuilder());
    try {
        fill(builder);
        try {
            return callModule(() => builder.to_cbor());
        } catch (error) {
            throw withLocation(error, "metadata");
        }
    } finally {
        releaseModuleObject(() => builder.free());
    }
}

/**
 * The metadata of a cryptainer, stored in clear in its `cryptainer_metadata` field: a map converted and checked
 * once, when the object is built, then usable by any number of encryptors. Its content is WA-CBOR bytes.
 */
export class CryptainerMetadata {
    readonly #waCbor: Uint8Array;

    private constructor(waCbor: Uint8Array) {
        this.#waCbor = waCbor;
    }

    /**
     * The metadata of a tree, a `Map` with string keys or a plain object, converted at once: later changes to the
     * tree do not change it. Its values are, recursively: `null`, booleans, safe integers, bigints in the signed
     * 64-bit range, strings, `Uint8Array`s, {@link FlightboxUuid}s, arrays and maps of such values. A value of
     * another type is the unsupported-type error, a malformed one the invalid-argument error, both located in the
     * tree (`metadata.sensors[2].ratio`); a tree nested deeper than WA-CBOR allows, or cyclic, is the
     * nesting-too-deep error. The rules of the Rust library are applied too: a map at the top (the invalid-profile
     * error), no Extended JSON keyword map (the decoding error). The nesting limit of a profile loaded with a lower
     * `maxCborNestingDepth` is applied when an encryptor is created.
     */
    static of(tree: MetadataMap): CryptainerMetadata {
        return new CryptainerMetadata(
            encodeWithBuilder((builder) => new MetadataWalk(builder, MAXIMUM_METADATA_DEPTH).value(tree, "metadata", 1)),
        );
    }

    /**
     * Metadata already encoded in WA-CBOR (the bytes of a map), copied and checked at once with the decoder of the
     * Rust library, under the largest WA-CBOR nesting depth: its decoding errors, and the invalid-profile error for
     * a top-level item that is not a map.
     */
    static fromWaCbor(bytes: Uint8Array): CryptainerMetadata {
        enterModule();
        const plainBytes = plainUint8Array(bytes, "bytes", "the metadata");
        return new CryptainerMetadata(encodeWithBuilder((builder) => callModule(() => builder.set_cbor(plainBytes))));
    }

    /** A copy of the WA-CBOR bytes of the metadata. */
    toWaCbor(): Uint8Array {
        return this.#waCbor.slice();
    }

    /** @internal The WA-CBOR bytes, not copied; the invalid-argument error for anything but a CryptainerMetadata. */
    static bytesOf(metadata: unknown): Uint8Array {
        if (!(metadata instanceof CryptainerMetadata)) {
            throw invalidArgument(
                "metadata",
                "a CryptainerMetadata is expected (CryptainerMetadata.of(tree) or CryptainerMetadata.fromWaCbor(bytes))",
            );
        }
        return metadata.#waCbor;
    }
}
