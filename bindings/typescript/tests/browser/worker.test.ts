// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Worker example (spec "Synchronous initialization in a worker"), in each browser engine: its outputs are
// compared with those of the same payload encrypted in the page, which differ only by their random bytes.

import { beforeAll, describe, expect, it } from "vitest";
import { CryptainerEncryptor, DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { readModuleBytes } from "../isolated/module_bytes.ts";
import { ALL_PAYLOAD_ALGOS_PROFILE, concatenate, generatedPayload, goldenProfile, runEncryptor, splitPayload } from "../shared/helpers.ts";

beforeAll(async () => {
    await initFlightbox();
});

function nextMessage(worker: Worker): Promise<{ type: string; [key: string]: unknown }> {
    return new Promise((resolve, reject) => {
        worker.addEventListener("message", (event) => resolve(event.data), { once: true });
        worker.addEventListener("error", (event) => reject(new Error(event.message)), { once: true });
    });
}

describe("the Worker example", () => {
    it("initializes synchronously in a worker and encrypts transferred chunks", async () => {
        const options = { documentFormat: "cbor", ciphertextLocation: "offloaded" } as const;
        const profileBytes = goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const payload = generatedPayload(1_000_000);
        const chunkSize = 65536;

        const worker = new Worker(new URL("./flightbox_worker.ts", import.meta.url), { type: "module" });
        try {
            const moduleBytes = (await readModuleBytes()).slice().buffer;
            const profileCopy = profileBytes.slice().buffer;
            worker.postMessage({ type: "start", moduleBytes, profileBytes: profileCopy, options }, [moduleBytes, profileCopy]);
            expect((await nextMessage(worker)).type).toBe("started");
            const ciphertexts: Uint8Array[] = [];
            for (const chunk of splitPayload(payload, chunkSize)) {
                const transferred = chunk.slice().buffer;
                worker.postMessage({ type: "chunk", chunk: transferred }, [transferred]);
                expect(transferred.byteLength).toBe(0);
                const reply = await nextMessage(worker);
                expect(reply.type).toBe("ciphertext");
                ciphertexts.push(reply["ciphertext"] as Uint8Array);
            }
            worker.postMessage({ type: "finalize" });
            const reply = await nextMessage(worker);
            expect(reply.type, String(reply["message"])).toBe("finished");
            const finished = reply["finished"] as { cryptainer: Uint8Array; remainingPayloadCiphertext: Uint8Array; documentFormat: string };

            const profile = DeviceProfile.load(profileBytes);
            const inPage = runEncryptor(CryptainerEncryptor.create(profile, options), splitPayload(payload, chunkSize));
            profile.close();
            expect(finished.documentFormat).toBe("cbor");
            expect(finished.cryptainer.length).toBe(inPage.finished.cryptainer.length);
            expect(concatenate([...ciphertexts, finished.remainingPayloadCiphertext]).length).toBe(inPage.payloadCiphertext.length);
            expect(ciphertexts.map((ciphertext) => ciphertext.length)).toEqual(inPage.chunkOutputs.map((output) => output.length));
        } finally {
            worker.terminate();
        }
    });
});
