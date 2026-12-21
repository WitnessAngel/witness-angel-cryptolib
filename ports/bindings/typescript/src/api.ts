// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The encryptor API (design D6): device profiles, encryptors and their finalization, over the objects of the
 * WebAssembly module, with the names common to every flightbox implementation (capability flightbox-encryptor-api).
 *
 * @module
 */

import {
    WasmEncryptor,
    WasmMetadataBuilder,
    WasmProfile,
    cryptainer_suffix,
} from "./wa_flightbox_wasm.js";
import { FlightboxError, invalidArgument } from "./errors.js";
import { CryptainerMetadata } from "./metadata.js";
import {
    checkLimits,
    checkOptions,
    type CheckedLimits,
    type CheckedOptions,
    type DocumentFormat,
    type EncryptorLimits,
    type EncryptorOptions,
    plainUint8Array,
} from "./options.js";
import { FLIGHTBOX_FILE_SUFFIX, callModule, enterModule, releaseModuleObject } from "./runtime.js";

/** The lowercase suffix of a cryptainer file name: that of its document format, or that of a flightbox file. */
export type CryptainerSuffix = ".crypt.json" | ".crypt.cbor" | ".flightbox";

/**
 * Where the payload ciphertext of a cryptainer goes: inside the cryptainer (`"inline"`), into a payload file of its
 * own (`"offloaded"`), or with the cryptainer documents into a single flightbox file (`"flightboxFile"`).
 */
export type CryptainerLayout = "inline" | "offloaded" | "flightboxFile";

/** What finalization returns: plain data, owned by the caller. */
export interface FinishedCryptainer {
    /**
     * The payload ciphertext the encryptor still held back, to append to the payload file (offloaded only); empty
     * for an inline cryptainer, and for a flightbox file, whose last ciphertext is in `remainingFileBytes`.
     */
    remainingPayloadCiphertext: Uint8Array;
    /**
     * For a flightbox file, its last bytes: the last chunk, if any, then the tail. The caller appends them to the
     * file, then commits the file to its storage device. `null` for the other layouts.
     */
    remainingFileBytes: Uint8Array | null;
    /** The cryptainer document, serialized in its document format; for a flightbox file, its tail. */
    document: Uint8Array;
    /** The document format of the cryptainer. */
    documentFormat: DocumentFormat;
    /** The lowercase suffix of the cryptainer file name: that of the format, or `.flightbox` for a flightbox file. */
    cryptainerSuffix: CryptainerSuffix;
}

const SYMBOL_DISPOSE: symbol | undefined = (Symbol as { dispose?: symbol }).dispose;

function wrongState(detail: string): FlightboxError {
    return new FlightboxError("WRONG_STATE", { detail });
}

/** A device profile: the cryptoconf and the trustees' public keys, loaded from its WA-CBOR file. */
export class DeviceProfile {
    #handle: WasmProfile | undefined;
    readonly #limits: Readonly<CheckedLimits>;

    private constructor(handle: WasmProfile, limits: CheckedLimits) {
        this.#handle = handle;
        this.#limits = Object.freeze(limits);
    }

    /**
     * Load a profile from the bytes of its WA-CBOR file (copied), checked against `limits`. Throws the
     * {@link FlightboxError} of the Rust library, with the location of the fault.
     */
    static load(bytes: Uint8Array, limits?: EncryptorLimits): DeviceProfile {
        enterModule();
        const checked = checkLimits(limits);
        const plainBytes = plainUint8Array(bytes, "bytes", "the profile");
        const handle = callModule(() =>
            WasmProfile.load(plainBytes, checked.maxKeyCipherNestingDepth, checked.maxCborNestingDepth, checked.maxRsaModulusBits));
        return new DeviceProfile(handle, checked);
    }

    /** The limits the profile was loaded with, every field set, frozen; available after {@link DeviceProfile.close} too. */
    get limits(): Readonly<Required<EncryptorLimits>> {
        return this.#limits;
    }

    /** Release the profile; encryptors already created from it are not affected. Idempotent. */
    close(): void {
        const handle = this.#handle;
        if (handle === undefined) {
            return;
        }
        this.#handle = undefined;
        releaseModuleObject(() => {
            handle.close();
            handle.free();
        });
    }

    /** @internal The module object, the wrong-state error once closed. */
    static handleOf(profile: DeviceProfile): WasmProfile {
        if (!(profile instanceof DeviceProfile)) {
            throw invalidArgument("profile", "a DeviceProfile is expected");
        }
        if (profile.#handle === undefined) {
            throw wrongState("the device profile is closed");
        }
        return profile.#handle;
    }
}

/** @internal A module builder holding `metadataBytes`, if any, created for one encryptor creation. */
export function withMetadataBuilder<T>(metadataBytes: Uint8Array | undefined, use: (builder: WasmMetadataBuilder) => T): T {
    const builder = callModule(() => new WasmMetadataBuilder());
    try {
        if (metadataBytes !== undefined) {
            callModule(() => builder.set_cbor(metadataBytes));
        }
        return use(builder);
    } finally {
        releaseModuleObject(() => builder.free());
    }
}

/** @internal The arguments of a creation call, checked. */
export interface CheckedCreation {
    profileHandle: WasmProfile;
    metadataBytes: Uint8Array | undefined;
    options: CheckedOptions;
}

/**
 * @internal Check the arguments of a creation call, in their order: the profile, the metadata (`undefined` or a
 * {@link CryptainerMetadata}), then the options, each read once. A flightbox file takes WA-CBOR as the default
 * document format, and refuses Extended JSON.
 */
export function checkCreation(
    profile: DeviceProfile,
    metadata: unknown,
    options: unknown,
    layout: CryptainerLayout = "inline",
): CheckedCreation {
    enterModule();
    const profileHandle = DeviceProfile.handleOf(profile);
    const metadataBytes = metadata === undefined ? undefined : CryptainerMetadata.bytesOf(metadata);
    const isFlightboxFile = layout === "flightboxFile";
    const checkedOptions = checkOptions(options, isFlightboxFile ? "cbor" : "json");
    if (isFlightboxFile && checkedOptions.documentFormat !== "cbor") {
        throw invalidArgument("options.documentFormat", 'the documents of a flightbox file are WA-CBOR: "cbor" or nothing is expected');
    }
    return { profileHandle, metadataBytes, options: checkedOptions };
}

/**
 * An encryptor creating one cryptainer: create it, give it the payload chunk by chunk, then finalize it. All the
 * randomness of the cryptainer is drawn at creation, from `crypto.getRandomValues`.
 */
export class CryptainerEncryptor {
    #handle: WasmEncryptor | undefined;
    readonly #documentFormat: DocumentFormat;
    readonly #layout: CryptainerLayout;
    readonly #flightboxFileHead: Uint8Array | null;

    private constructor(
        handle: WasmEncryptor,
        documentFormat: DocumentFormat,
        layout: CryptainerLayout,
        flightboxFileHead: Uint8Array | null,
    ) {
        this.#handle = handle;
        this.#documentFormat = documentFormat;
        this.#layout = layout;
        this.#flightboxFileHead = flightboxFileHead;
    }

    /**
     * Create an encryptor whose payload ciphertext is stored in the cryptainer, the chunk calls returning nothing.
     * `metadata` is optional: pass `undefined` to give options alone. See {@link EncryptorOptions} for the
     * defaults.
     */
    static createInline(profile: DeviceProfile, metadata?: CryptainerMetadata, options?: EncryptorOptions): CryptainerEncryptor {
        return CryptainerEncryptor.createChecked(checkCreation(profile, metadata, options, "inline"), "inline");
    }

    /**
     * Create an encryptor whose payload ciphertext is returned by each chunk call and by the finalization
     * (`remainingPayloadCiphertext`), for a payload file of its own.
     */
    static createOffloaded(profile: DeviceProfile, metadata?: CryptainerMetadata, options?: EncryptorOptions): CryptainerEncryptor {
        return CryptainerEncryptor.createChecked(checkCreation(profile, metadata, options, "offloaded"), "offloaded");
    }

    /**
     * Create an encryptor whose outputs are the bytes of a flightbox file (format specification
     * `docs/specifications/flightbox_file_format.md`), in WA-CBOR: `options.documentFormat` may be omitted or
     * `"cbor"`, `"json"` being the invalid-argument error. The caller writes the file, in this order, and commits it
     * at two points (section 11.2 of that specification); the module commits nothing:
     *
     * 1. {@link CryptainerEncryptor.flightboxFileHead}, the label and the head, **then commits the file** to its
     *    storage device (`FileHandle.sync()`, `fsync()`), before the first chunk call: the head holds the wrapped keys;
     * 2. the bytes returned by each chunk call, one chunk at most, as they come (no commit needed);
     * 3. the `remainingFileBytes` of the finalization, the last chunk and the tail, **then commits the file** again.
     *
     * A file of the caller is written under its final name followed by `TEMPORARY_FILE_SUFFIX` (`~`), and renamed
     * once the second commit is done. The `encryptToFiles` helper of the `./node` entry point does all of this.
     */
    static createFlightboxFile(profile: DeviceProfile, metadata?: CryptainerMetadata, options?: EncryptorOptions): CryptainerEncryptor {
        return CryptainerEncryptor.createChecked(checkCreation(profile, metadata, options, "flightboxFile"), "flightboxFile");
    }

    /**
     * @internal An encryptor from arguments already checked, for `layout` (that given to {@link checkCreation}):
     * the helpers that also act on the format or the location (file names, the payload file) create it from their
     * own reading of the options, never from a second one.
     */
    static createChecked(creation: CheckedCreation, layout: CryptainerLayout): CryptainerEncryptor {
        enterModule();
        const { profileHandle, metadataBytes, options } = creation;
        const handle = withMetadataBuilder(metadataBytes, (builder) =>
            callModule(() =>
                layout === "flightboxFile"
                    ? WasmEncryptor.create_flightbox_file(profileHandle, builder, options.payloadProcessingSliceSize)
                    : WasmEncryptor.create(
                        profileHandle,
                        builder,
                        options.documentFormat,
                        options.payloadProcessingSliceSize,
                        layout === "offloaded",
                    )));
        return CryptainerEncryptor.fromHandle(handle, options.documentFormat, layout);
    }

    /**
     * @internal An encryptor over a module object created for `layout` (here, or by the test build's deterministic
     * creation), which it owns: released if the head of a flightbox file cannot be copied out.
     */
    static fromHandle(handle: WasmEncryptor, documentFormat: DocumentFormat, layout: CryptainerLayout): CryptainerEncryptor {
        let flightboxFileHead: Uint8Array | null = null;
        if (layout === "flightboxFile") {
            try {
                flightboxFileHead = callModule(() => handle.flightbox_file_head());
            } catch (error) {
                releaseModuleObject(() => {
                    handle.close();
                    handle.free();
                });
                throw error;
            }
        }
        return new CryptainerEncryptor(handle, documentFormat, layout, flightboxFileHead);
    }

    /** @internal The module object, the wrong-state error once closed. */
    static handleOf(encryptor: CryptainerEncryptor): WasmEncryptor {
        if (encryptor.#handle === undefined) {
            throw wrongState("the encryptor is closed");
        }
        return encryptor.#handle;
    }

    /** The document format of the cryptainer, in every state of the encryptor (WA-CBOR for a flightbox file). */
    get documentFormat(): DocumentFormat {
        return this.#documentFormat;
    }

    /**
     * Whether the payload ciphertext is out of the cryptainer document rather than inline, in every state of the
     * encryptor: true for a flightbox file too, whose documents carry the offloaded marker.
     */
    get isOffloaded(): boolean {
        return this.#layout !== "inline";
    }

    /** Whether the encryptor writes a flightbox file ({@link CryptainerEncryptor.createFlightboxFile}), in every state. */
    get isFlightboxFile(): boolean {
        return this.#layout === "flightboxFile";
    }

    /**
     * For a flightbox file, its first bytes, the label and the head, as a new array: the caller writes them, then
     * commits the file to its storage device, before the first chunk call. Available in every state of the
     * encryptor; `null` for the other layouts.
     */
    get flightboxFileHead(): Uint8Array | null {
        return this.#flightboxFileHead === null ? null : this.#flightboxFileHead.slice();
    }

    /**
     * Encrypt the next chunk of the payload, of any length, read during the call only. Returns the payload
     * ciphertext produced, possibly empty (always empty inline); for a flightbox file, the bytes of the file it
     * produced: one chunk holding that ciphertext, or nothing. A chunk that is not a `Uint8Array` is the
     * invalid-argument error; any error leaves the encryptor failed.
     */
    encryptChunk(chunk: Uint8Array): Uint8Array {
        enterModule();
        const handle = CryptainerEncryptor.handleOf(this);
        let plainChunk: Uint8Array | undefined;
        try {
            plainChunk = plainUint8Array(chunk, "chunk", "the chunk");
        } catch {
            // Not given to the module (a Proxy would make it throw from a property read, terminating the instance):
            // `undefined` makes it fail the encryptor with the invalid-argument error, as for any other wrong type
            plainChunk = undefined;
        }
        return callModule(() => handle.encrypt_chunk(plainChunk));
    }

    /**
     * Finalize the cryptainer, at most once. For a flightbox file, the caller appends `remainingFileBytes` to the
     * file, then commits it to its storage device.
     */
    finalizeCryptainer(): FinishedCryptainer {
        enterModule();
        const handle = CryptainerEncryptor.handleOf(this);
        const isFlightboxFile = this.#layout === "flightboxFile";
        const finished = callModule(() => handle.finalize_cryptainer());
        try {
            return callModule(() => {
                const documentFormat = finished.document_format as DocumentFormat;
                // For a flightbox file, the module gives the remaining file bytes where it gives the remaining
                // payload ciphertext of an offloaded cryptainer
                const remainingBytes = finished.remaining_payload_ciphertext();
                return {
                    remainingPayloadCiphertext: isFlightboxFile ? new Uint8Array(0) : remainingBytes,
                    remainingFileBytes: isFlightboxFile ? remainingBytes : null,
                    document: finished.cryptainer(),
                    documentFormat,
                    cryptainerSuffix: isFlightboxFile
                        ? FLIGHTBOX_FILE_SUFFIX
                        : cryptainer_suffix(documentFormat) as CryptainerSuffix,
                };
            });
        } finally {
            releaseModuleObject(() => finished.free());
        }
    }

    /** Abandon the cryptainer if not finalized, wiping its secrets, and release the encryptor. Idempotent. */
    close(): void {
        const handle = this.#handle;
        if (handle === undefined) {
            return;
        }
        this.#handle = undefined;
        releaseModuleObject(() => {
            handle.close();
            handle.free();
        });
    }
}

// `[Symbol.dispose]` where the runtime defines `Symbol.dispose` (Node.js 24, Chrome 125, Firefox 141, Safari 27.3)
export interface DeviceProfile {
    /** {@link DeviceProfile.close}, for `using` declarations; defined where the runtime has `Symbol.dispose`. */
    [Symbol.dispose](): void;
}
export interface CryptainerEncryptor {
    /** {@link CryptainerEncryptor.close}, for `using` declarations; defined where the runtime has `Symbol.dispose`. */
    [Symbol.dispose](): void;
}
if (typeof SYMBOL_DISPOSE === "symbol") {
    for (const prototype of [DeviceProfile.prototype, CryptainerEncryptor.prototype]) {
        Object.defineProperty(prototype, SYMBOL_DISPOSE, {
            value: function dispose(this: { close(): void }): void {
                this.close();
            },
            writable: true,
            configurable: true,
        });
    }
}

/** Encrypt a whole payload into an inline cryptainer, whose document is returned. */
export function encryptPayloadInOneCall(
    profile: DeviceProfile,
    payload: Uint8Array,
    metadata?: CryptainerMetadata,
    options?: EncryptorOptions,
): Uint8Array {
    enterModule();
    const creation = checkCreation(profile, metadata, options);
    const plainPayload = plainUint8Array(payload, "payload", "the payload");
    const encryptor = CryptainerEncryptor.createChecked(creation, "inline");
    try {
        encryptor.encryptChunk(plainPayload);
        return encryptor.finalizeCryptainer().document;
    } finally {
        encryptor.close();
    }
}
