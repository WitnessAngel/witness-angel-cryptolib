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
import { callModule, enterModule, releaseModuleObject } from "./runtime.js";

/** The lowercase suffix of a cryptainer file name. */
export type CryptainerSuffix = ".crypt.json" | ".crypt.cbor";

/** What finalization returns: plain data, owned by the caller. */
export interface FinishedCryptainer {
    /** The payload ciphertext the encryptor still held back, to append to the payload file (offloaded only). */
    remainingPayloadCiphertext: Uint8Array;
    /** The cryptainer document, serialized in its document format. */
    document: Uint8Array;
    /** The document format of the cryptainer. */
    documentFormat: DocumentFormat;
    /** The lowercase suffix of the cryptainer file name for that format. */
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
 * {@link CryptainerMetadata}), then the options, each read once.
 */
export function checkCreation(profile: DeviceProfile, metadata: unknown, options: unknown): CheckedCreation {
    enterModule();
    const profileHandle = DeviceProfile.handleOf(profile);
    const metadataBytes = metadata === undefined ? undefined : CryptainerMetadata.bytesOf(metadata);
    return { profileHandle, metadataBytes, options: checkOptions(options) };
}

/**
 * An encryptor creating one cryptainer: create it, give it the payload chunk by chunk, then finalize it. All the
 * randomness of the cryptainer is drawn at creation, from `crypto.getRandomValues`.
 */
export class CryptainerEncryptor {
    #handle: WasmEncryptor | undefined;
    readonly #documentFormat: DocumentFormat;
    readonly #offloaded: boolean;

    private constructor(handle: WasmEncryptor, documentFormat: DocumentFormat, offloaded: boolean) {
        this.#handle = handle;
        this.#documentFormat = documentFormat;
        this.#offloaded = offloaded;
    }

    /**
     * Create an encryptor whose payload ciphertext is stored in the cryptainer, the chunk calls returning nothing.
     * `metadata` is optional: pass `undefined` to give options alone. See {@link EncryptorOptions} for the
     * defaults.
     */
    static createInline(profile: DeviceProfile, metadata?: CryptainerMetadata, options?: EncryptorOptions): CryptainerEncryptor {
        return CryptainerEncryptor.createChecked(checkCreation(profile, metadata, options), false);
    }

    /**
     * Create an encryptor whose payload ciphertext is returned by each chunk call and by the finalization
     * (`remainingPayloadCiphertext`), for a payload file of its own.
     */
    static createOffloaded(profile: DeviceProfile, metadata?: CryptainerMetadata, options?: EncryptorOptions): CryptainerEncryptor {
        return CryptainerEncryptor.createChecked(checkCreation(profile, metadata, options), true);
    }

    /**
     * @internal An encryptor from arguments already checked: the helpers that also act on the format or the
     * location (file names, the payload file) create it from their own reading of the options, never from a second
     * one.
     */
    static createChecked(creation: CheckedCreation, offloaded: boolean): CryptainerEncryptor {
        enterModule();
        const { profileHandle, metadataBytes, options } = creation;
        const handle = withMetadataBuilder(metadataBytes, (builder) =>
            callModule(() =>
                WasmEncryptor.create(
                    profileHandle, builder, options.documentFormat, options.payloadProcessingSliceSize, offloaded,
                )));
        return new CryptainerEncryptor(handle, options.documentFormat, offloaded);
    }

    /** @internal An encryptor over a module object created elsewhere (the test build's deterministic one). */
    static fromHandle(handle: WasmEncryptor, documentFormat: DocumentFormat, offloaded: boolean): CryptainerEncryptor {
        return new CryptainerEncryptor(handle, documentFormat, offloaded);
    }

    /** @internal The module object, the wrong-state error once closed. */
    static handleOf(encryptor: CryptainerEncryptor): WasmEncryptor {
        if (encryptor.#handle === undefined) {
            throw wrongState("the encryptor is closed");
        }
        return encryptor.#handle;
    }

    /** The document format of the cryptainer, in every state of the encryptor. */
    get documentFormat(): DocumentFormat {
        return this.#documentFormat;
    }

    /** Whether the payload ciphertext is offloaded rather than inline, in every state of the encryptor. */
    get isOffloaded(): boolean {
        return this.#offloaded;
    }

    /**
     * Encrypt the next chunk of the payload, of any length, read during the call only. Returns the payload
     * ciphertext produced, possibly empty (always empty inline). A chunk that is not a `Uint8Array` is the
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

    /** Finalize the cryptainer, at most once. */
    finalizeCryptainer(): FinishedCryptainer {
        enterModule();
        const handle = CryptainerEncryptor.handleOf(this);
        const finished = callModule(() => handle.finalize_cryptainer());
        try {
            return callModule(() => {
                const documentFormat = finished.document_format as DocumentFormat;
                return {
                    remainingPayloadCiphertext: finished.remaining_payload_ciphertext(),
                    document: finished.cryptainer(),
                    documentFormat,
                    cryptainerSuffix: cryptainer_suffix(documentFormat) as CryptainerSuffix,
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
    const encryptor = CryptainerEncryptor.createChecked(creation, false);
    try {
        encryptor.encryptChunk(plainPayload);
        return encryptor.finalizeCryptainer().document;
    } finally {
        encryptor.close();
    }
}
