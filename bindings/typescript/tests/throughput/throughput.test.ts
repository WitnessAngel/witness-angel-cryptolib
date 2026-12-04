// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Throughput of the module (task 7.3), run by the projects "node-throughput" and "browsers-throughput" when
// WA_MEASURE_THROUGHPUT=1: 64 MiB in 1 MiB chunks through an offloaded encryptor with platform randomness, for a
// single payload layer in AES_EAX and in CHACHA20_POLY1305, after a 4 MiB warm-up. Each result is printed as a
// "throughput" line, whose figures the README records by hand; nothing is asserted beyond the output length.

import { describe, expect, it } from "vitest";
import { CryptainerEncryptor, DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { decodeBase64, generatedPayload, TEST_PROFILES } from "../shared/helpers.js";

const CHUNK_SIZE = 1024 * 1024;
const MEASURED_CHUNKS = 64;
const WARM_UP_CHUNKS = 4;

function encryptChunks(profile: DeviceProfile, chunk: Uint8Array, count: number): number {
    const encryptor = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
    let length = 0;
    for (let index = 0; index < count; index++) {
        length += encryptor.encryptChunk(chunk).length;
    }
    length += encryptor.finalize().remainingPayloadCiphertext.length;
    encryptor.close();
    return length;
}

describe("throughput", () => {
    for (const cipher of ["AES_EAX", "CHACHA20_POLY1305"]) {
        it(cipher, async () => {
            await initFlightbox();
            const profile = DeviceProfile.load(decodeBase64(TEST_PROFILES[`throughput_${cipher.toLowerCase()}`]!.cbor_base64));
            const chunk = generatedPayload(CHUNK_SIZE);
            encryptChunks(profile, chunk, WARM_UP_CHUNKS);
            const started = performance.now();
            const length = encryptChunks(profile, chunk, MEASURED_CHUNKS);
            const seconds = (performance.now() - started) / 1000;
            profile.close();
            expect(length).toBeGreaterThanOrEqual(MEASURED_CHUNKS * CHUNK_SIZE);
            const engine = typeof navigator !== "undefined" ? navigator.userAgent : `Node.js ${process.version}`;
            console.log(`throughput ${cipher} ${(MEASURED_CHUNKS / seconds).toFixed(1)} MiB/s (${engine})`);
        });
    }
});
