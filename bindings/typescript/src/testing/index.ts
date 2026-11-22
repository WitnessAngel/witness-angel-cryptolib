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
    deterministic_random_draws,
} from "../wa_flightbox_wasm.js";
import { CryptainerEncryptor, DeviceProfile, withMetadataBuilder } from "../api.js";
import { checkOptions, type EncryptorOptions } from "../options.js";
import { callModule, enterModule } from "../runtime.js";

/** The start time of the test drivers' clock, in 1/10000 s, as with their default `--time`. */
export const DEFAULT_START_TIME = 17_672_256_000_000n;

/**
 * An encryptor whose randomness is the splitmix64 generator of the test drivers seeded with `seed`, and whose
 * clock starts at `startTime` and is incremented at each read, as with the drivers' `--seed` and `--time`.
 */
export function createDeterministicEncryptor(
    profile: DeviceProfile,
    options: EncryptorOptions | undefined,
    seed: bigint,
    startTime: bigint = DEFAULT_START_TIME,
): CryptainerEncryptor {
    enterModule();
    const checked = checkOptions(options);
    const { handle: profileHandle, cborNestingDepth } = DeviceProfile.handleOf(profile);
    const handle = withMetadataBuilder(checked, cborNestingDepth, (builder) =>
        callModule(() =>
            create_deterministic_encryptor(
                profileHandle,
                builder,
                checked.documentFormat,
                checked.payloadProcessingSliceSize,
                checked.offloaded,
                seed,
                startTime,
            )));
    return CryptainerEncryptor.fromHandle(handle);
}

/** The random draws of at least 12 bytes that {@link createDeterministicEncryptor} makes for the same arguments. */
export function deterministicRandomDraws(
    profile: DeviceProfile,
    options: EncryptorOptions | undefined,
    seed: bigint,
    startTime: bigint = DEFAULT_START_TIME,
): Uint8Array[] {
    enterModule();
    const checked = checkOptions(options);
    const { handle: profileHandle, cborNestingDepth } = DeviceProfile.handleOf(profile);
    const draws = withMetadataBuilder(checked, cborNestingDepth, (builder) =>
        callModule(() =>
            deterministic_random_draws(
                profileHandle,
                builder,
                checked.documentFormat,
                checked.payloadProcessingSliceSize,
                checked.offloaded,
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
