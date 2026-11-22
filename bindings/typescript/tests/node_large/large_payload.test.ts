// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// 2^32 + 17 bytes through the module (spec "4 GiB and 17 bytes", design D9), run when WA_RUN_LARGE_PAYLOAD_TESTS=1:
// the generated payload of large_payload_reference, in 1 MiB chunks, through an offloaded encryptor of the test
// build under the deterministic generator (seed 1, default time), hashed with node:crypto and written nowhere. The
// digests must equal those that large_payload_reference printed for the same profile into
// $WA_LARGE_PAYLOAD_REFERENCE; $WA_LARGE_PAYLOAD_PROFILE is the profile file (synthetic_all_payload_algos, with
// AES_CBC, AES_EAX and CHACHA20_POLY1305 layers).

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { createDeterministicEncryptor } from "#flightbox-test-build/testing";

const enabled = process.env["WA_RUN_LARGE_PAYLOAD_TESTS"] === "1";
const CHUNK_SIZE = 1024 * 1024;

interface Reference {
    payload_length: number;
    payload_ciphertext_length: number;
    payload_ciphertext_sha256: string;
    cryptainer_length: number;
    cryptainer_sha256: string;
    seconds: number;
}

/** Fill `chunk` with the payload bytes from `offset`: byte i is (i * 7 + floor(i / 65521)) mod 256. */
function fillPayload(chunk: Uint8Array, offset: number): void {
    let quotient = Math.floor(offset / 65521);
    let remainder = offset % 65521;
    let base = (offset * 7) % 256;
    for (let position = 0; position < chunk.length; position++) {
        chunk[position] = (base + quotient) & 0xff;
        base = (base + 7) & 0xff;
        if (++remainder === 65521) {
            remainder = 0;
            quotient++;
        }
    }
}

describe.skipIf(!enabled)("4 GiB and 17 bytes", () => {
    it("give the digests of the Rust library", async () => {
        const reference = JSON.parse(await readFile(process.env["WA_LARGE_PAYLOAD_REFERENCE"]!, "utf8")) as Reference;
        await initFlightbox();
        const profile = DeviceProfile.load(new Uint8Array(await readFile(process.env["WA_LARGE_PAYLOAD_PROFILE"]!)));
        const encryptor = createDeterministicEncryptor(profile, { documentFormat: "cbor", ciphertextLocation: "offloaded" }, 1n);
        profile.close();
        const payloadHash = createHash("sha256");
        let ciphertextLength = 0;
        const chunk = new Uint8Array(CHUNK_SIZE);
        const started = performance.now();
        for (let offset = 0; offset < reference.payload_length; offset += CHUNK_SIZE) {
            const view = chunk.subarray(0, Math.min(CHUNK_SIZE, reference.payload_length - offset));
            fillPayload(view, offset);
            const ciphertext = encryptor.encryptChunk(view);
            payloadHash.update(ciphertext);
            ciphertextLength += ciphertext.length;
        }
        const finished = encryptor.finalize();
        encryptor.close();
        payloadHash.update(finished.remainingPayloadCiphertext);
        ciphertextLength += finished.remainingPayloadCiphertext.length;
        const seconds = (performance.now() - started) / 1000;
        console.log(
            `${reference.payload_length} bytes in ${seconds.toFixed(1)} s ` +
                `(${(reference.payload_length / 2 ** 20 / seconds).toFixed(1)} MiB/s through the layers; ` +
                `native reference ${reference.seconds} s)`,
        );
        expect(ciphertextLength).toBe(reference.payload_ciphertext_length);
        expect(payloadHash.digest("hex")).toBe(reference.payload_ciphertext_sha256);
        expect(finished.cryptainer.length).toBe(reference.cryptainer_length);
        expect(createHash("sha256").update(finished.cryptainer).digest("hex")).toBe(reference.cryptainer_sha256);
    });
});
