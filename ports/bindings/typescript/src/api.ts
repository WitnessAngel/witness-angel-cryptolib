// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The encryptor API (design D6): device profiles, encryptors and their finalization, over the objects of the
 * WebAssembly module.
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
import { buildMetadata } from "./metadata.js";
import {
    checkLimits,
    checkOptions,
    type CheckedOptions,
    type DocumentFormat,
    type EncryptorOptions,
    type FlightboxLimits,
    plainUint8Array,
} from "./options.js";
import { callModule, enterModule, releaseModuleObject } from "./runtime.js";

/** The lowercase suffix of a cryptainer file name. */
export type CryptainerSuffix = ".crypt.json" | ".crypt.cbor";

/** What finalization returns: plain data, owned by the caller. */
export interface FinishedCryptainer {
    /** The payload ciphertext the encryptor still held back, to append to the payload file (offloaded only). */
    remainingPayloadCiphertext: Uint8Array;
    /** The cryptainer document. */
    cryptainer: Uint8Array;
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
    readonly #cborNestingDepth: number;

    private constructor(handle: WasmProfile, cborNestingDepth: number) {
        this.#handle = handle;
        this.#cborNestingDepth = cborNestingDepth;
    }

    /**
     * Load a profile from the bytes of its WA-CBOR file (copied), checked against `limits`. Throws the
     * {@link FlightboxError} of the Rust library, with the location of the fault.
     */
    static load(bytes: Uint8Array, limits?: FlightboxLimits): DeviceProfile {
        enterModule();
        const checked = checkLimits(limits);
        const plainBytes = plainUint8Array(bytes, "bytes", "the profile");
        const handle = callModule(() =>
            WasmProfile.load(plainBytes, checked.keyCipherNestingDepth, checked.cborNestingDepth, checked.rsaModulusMaxBits));
        return new DeviceProfile(handle, checked.cborNestingDepth);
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
    static handleOf(profile: DeviceProfile): { handle: WasmProfile; cborNestingDepth: number } {
        if (!(profile instanceof DeviceProfile)) {
            throw invalidArgument("profile", "a DeviceProfile is expected");
        }
        if (profile.#handle === undefined) {
            throw wrongState("the device profile is closed");
        }
        return { handle: profile.#handle, cborNestingDepth: profile.#cborNestingDepth };
    }
}

/** @internal The module objects of the metadata of `options`, created for one encryptor creation. */
export function withMetadataBuilder<T>(
    options: ReturnType<typeof checkOptions>,
    cborNestingDepth: number,
    use: (builder: WasmMetadataBuilder) => T,
): T {
    const builder = callModule(() => new WasmMetadataBuilder());
    try {
        // Metadata nests one level below the top of the cryptainer: one level less than the CBOR limit
        buildMetadata(builder, options.metadata, options.metadataCbor, cborNestingDepth - 1);
        return use(builder);
    } finally {
        releaseModuleObject(() => builder.free());
    }
}

/**
 * An encryptor creating one cryptainer: create it, give it the payload chunk by chunk, then finalize it. All the
 * randomness of the cryptainer is drawn at creation, from `crypto.getRandomValues`.
 */
export class CryptainerEncryptor {
    #handle: WasmEncryptor | undefined;

    private constructor(handle: WasmEncryptor) {
        this.#handle = handle;
    }

    /** Create an encryptor from a profile; see {@link EncryptorOptions} for the defaults. */
    static create(profile: DeviceProfile, options?: EncryptorOptions): CryptainerEncryptor {
        enterModule();
        return CryptainerEncryptor.createWithCheckedOptions(profile, checkOptions(options));
    }

    /**
     * @internal An encryptor from options already checked: the helpers that also act on the format or the location
     * (file names, the payload file) create it from their own reading of the options, never from a second one.
     */
    static createWithCheckedOptions(profile: DeviceProfile, checked: CheckedOptions): CryptainerEncryptor {
        enterModule();
        const { handle: profileHandle, cborNestingDepth } = DeviceProfile.handleOf(profile);
        const handle = withMetadataBuilder(checked, cborNestingDepth, (builder) =>
            callModule(() =>
                WasmEncryptor.create(
                    profileHandle, builder, checked.documentFormat, checked.payloadProcessingSliceSize, checked.offloaded,
                )));
        return new CryptainerEncryptor(handle);
    }

    /** @internal An encryptor over a module object created elsewhere (the test build's deterministic one). */
    static fromHandle(handle: WasmEncryptor): CryptainerEncryptor {
        return new CryptainerEncryptor(handle);
    }

    /** @internal The module object, the wrong-state error once closed. */
    static handleOf(encryptor: CryptainerEncryptor): WasmEncryptor {
        if (encryptor.#handle === undefined) {
            throw wrongState("the encryptor is closed");
        }
        return encryptor.#handle;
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
    finalize(): FinishedCryptainer {
        enterModule();
        const handle = CryptainerEncryptor.handleOf(this);
        const finished = callModule(() => handle.finalize_cryptainer());
        try {
            return callModule(() => {
                const documentFormat = finished.document_format as DocumentFormat;
                return {
                    remainingPayloadCiphertext: finished.remaining_payload_ciphertext(),
                    cryptainer: finished.cryptainer(),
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

/** Encrypt a whole payload into an inline cryptainer, returned. */
export function encryptPayloadInOneCall(
    profile: DeviceProfile,
    payload: Uint8Array,
    options?: Omit<EncryptorOptions, "ciphertextLocation">,
): Uint8Array {
    enterModule();
    // Read once: a second reading of the options could give an offloaded encryptor, whose ciphertext is not kept here
    const checked = checkOptions(options, false);
    const plainPayload = plainUint8Array(payload, "payload", "the payload");
    const encryptor = CryptainerEncryptor.createWithCheckedOptions(profile, checked);
    try {
        encryptor.encryptChunk(plainPayload);
        return encryptor.finalize().cryptainer;
    } finally {
        encryptor.close();
    }
}
