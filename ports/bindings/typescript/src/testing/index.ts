// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Test builds only (`dist-test/`, design D4): encryptors over the deterministic generator and clock of the test
 * drivers, the draws of a run, and a provoked trap. **Their randomness is predictable.** This directory is compiled
 * into the test build only, and excluded from the package files.
 *
 * @module
 */

import {
    create_deterministic_encryptor,
    create_deterministic_flightbox_file_encryptor,
    deterministic_random_draws,
} from "../wa_flightbox_wasm.js";
import { CryptainerEncryptor, checkCreation, withMetadataBuilder, type DeviceProfile } from "../api.js";
import { invalidArgument } from "../errors.js";
import type { CryptainerMetadata } from "../metadata.js";
import type { EncryptorOptions } from "../options.js";
import { callModule, enterModule } from "../runtime.js";

/** The start time of the test drivers' clock, in 1/10000 s, as with their default `--time`. */
export const DEFAULT_START_TIME = 17_672_256_000_000n;

/** Where the payload ciphertext goes, as chosen by `createInline` or `createOffloaded` in the public API. */
export type PayloadCiphertextPlacement = "inline" | "offloaded";

function isOffloaded(placement: unknown): boolean {
    if (placement !== "inline" && placement !== "offloaded") {
        throw invalidArgument("placement", 'one of "inline", "offloaded" is expected');
    }
    return placement === "offloaded";
}

/**
 * An encryptor whose randomness is the splitmix64 generator of the test drivers seeded with `seed`, and whose
 * clock starts at `startTime` and is incremented at each read, as with the drivers' `--seed` and `--time`. The other
 * arguments are those of `CryptainerEncryptor.createInline` or `createOffloaded`, chosen by `placement`.
 */
export function createDeterministicEncryptor(
    profile: DeviceProfile,
    placement: PayloadCiphertextPlacement,
    metadata: CryptainerMetadata | undefined,
    options: EncryptorOptions | undefined,
    seed: bigint,
    startTime: bigint = DEFAULT_START_TIME,
): CryptainerEncryptor {
    enterModule();
    const offloaded = isOffloaded(placement);
    const { profileHandle, metadataBytes, options: checked } = checkCreation(profile, metadata, options);
    const handle = withMetadataBuilder(metadataBytes, (builder) =>
        callModule(() =>
            create_deterministic_encryptor(
                profileHandle,
                builder,
                checked.documentFormat,
                checked.payloadProcessingSliceSize,
                offloaded,
                seed,
                startTime,
            )));
    return CryptainerEncryptor.fromHandle(handle, checked.documentFormat, offloaded ? "offloaded" : "inline");
}

/**
 * A flightbox file encryptor over the same deterministic generator and clock as {@link createDeterministicEncryptor},
 * as with the drivers' `--output-flightbox`. The other arguments are those of
 * `CryptainerEncryptor.createFlightboxFile`; it draws the same random bytes as an offloaded WA-CBOR encryptor.
 */
export function createDeterministicFlightboxFileEncryptor(
    profile: DeviceProfile,
    metadata: CryptainerMetadata | undefined,
    options: EncryptorOptions | undefined,
    seed: bigint,
    startTime: bigint = DEFAULT_START_TIME,
): CryptainerEncryptor {
    enterModule();
    const { profileHandle, metadataBytes, options: checked } = checkCreation(profile, metadata, options, "flightboxFile");
    const handle = withMetadataBuilder(metadataBytes, (builder) =>
        callModule(() =>
            create_deterministic_flightbox_file_encryptor(
                profileHandle,
                builder,
                checked.payloadProcessingSliceSize,
                seed,
                startTime,
            )));
    return CryptainerEncryptor.fromHandle(handle, checked.documentFormat, "flightboxFile");
}

/** The random draws of at least 12 bytes that {@link createDeterministicEncryptor} makes for the same arguments. */
export function deterministicRandomDraws(
    profile: DeviceProfile,
    placement: PayloadCiphertextPlacement,
    metadata: CryptainerMetadata | undefined,
    options: EncryptorOptions | undefined,
    seed: bigint,
    startTime: bigint = DEFAULT_START_TIME,
): Uint8Array[] {
    enterModule();
    const offloaded = isOffloaded(placement);
    const { profileHandle, metadataBytes, options: checked } = checkCreation(profile, metadata, options);
    const draws = withMetadataBuilder(metadataBytes, (builder) =>
        callModule(() =>
            deterministic_random_draws(
                profileHandle,
                builder,
                checked.documentFormat,
                checked.payloadProcessingSliceSize,
                offloaded,
                seed,
                startTime,
            )));
    return Array.from(draws as unknown[], (draw) => draw as Uint8Array);
}

/** Make the next chunk call of `encryptor` panic, which traps the instance (`panic = "abort"`). */
export function triggerTrapOnNextChunk(encryptor: CryptainerEncryptor): void {
    const handle = CryptainerEncryptor.handleOf(encryptor);
    callModule(() => handle.trap_on_next_chunk());
}
