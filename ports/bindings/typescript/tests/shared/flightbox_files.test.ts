// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Flightbox file encryptors (OpenSpec change generalize-flightbox-file-format: specs "TypeScript flightbox file
// encryptor", "Commit points of the bindings that return bytes", "Flightbox file getter", "Finished cryptainer of a
// flightbox file", "Flightbox suffix constants", "Flightbox basename helpers", and those of the WebAssembly module), in
// every runtime and engine; the golden flightbox cases are in golden_parity_cases.test.ts, and the decryption by
// wacryptolib of files assembled by the caller in tests/node/binding_outputs.test.ts.

import { beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    CryptainerMetadata,
    DeviceProfile,
    FLIGHTBOX_FILE_SUFFIX,
    TEMPORARY_FILE_SUFFIX,
    cryptainerFileName,
    flightboxFileName,
    initFlightbox,
    normalizeCryptainerBasename,
} from "#flightbox-test-build";
import { createDeterministicEncryptor, createDeterministicFlightboxFileEncryptor } from "#flightbox-test-build/testing";
import {
    ALL_PAYLOAD_ALGOS_PROFILE,
    FLIGHTBOX_FILE_LABEL,
    METADATA_TREES,
    SINGLE_LAYER_PROFILE,
    chunkItemContent,
    concatenate,
    expectFlightboxError,
    expectSameBytes,
    generatedPayload,
    goldenProfile,
    runEncryptor,
    runFlightboxFileEncryptor,
    splitPayload,
} from "./helpers.ts";

const SEED = 20261221n;

beforeAll(async () => {
    await initFlightbox();
});

function loadGoldenProfile(name = SINGLE_LAYER_PROFILE): DeviceProfile {
    return DeviceProfile.load(goldenProfile(name));
}

/** The chunk contents of the outputs of a run, the last chunk being the remaining file bytes before the tail. */
function chunkContentsOf(chunkOutputs: readonly Uint8Array[], remainingFileBytes: Uint8Array, tail: Uint8Array): Uint8Array[] {
    expectSameBytes(remainingFileBytes.subarray(remainingFileBytes.length - tail.length), tail, "tail at the end of the file");
    const lastChunk = remainingFileBytes.subarray(0, remainingFileBytes.length - tail.length);
    return [...chunkOutputs, lastChunk].map(chunkItemContent).filter((content) => content !== null);
}

describe("the flightbox file encryptor", () => {
    it("gives the head before the first chunk, one chunk per call, then the last chunk and the tail (spec \"TypeScript commit points\")", () => {
        const profile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const encryptor = CryptainerEncryptor.createFlightboxFile(profile, CryptainerMetadata.of(METADATA_TREES["ascii"]!()));
        profile.close();
        const head = encryptor.flightboxFileHead!;
        expectSameBytes(head.subarray(0, FLIGHTBOX_FILE_LABEL.length), FLIGHTBOX_FILE_LABEL, "label");
        expect(head.length).toBeGreaterThan(FLIGHTBOX_FILE_LABEL.length + 100);
        const chunkOutputs = [encryptor.encryptChunk(generatedPayload(70_001)), encryptor.encryptChunk(generatedPayload(5, 70_001))];
        const finished = encryptor.finalizeCryptainer();
        encryptor.close();
        for (const output of chunkOutputs) {
            chunkItemContent(output);
        }
        expect(chunkOutputs[0]!.length).toBeGreaterThan(70_001);
        expect(finished.remainingPayloadCiphertext.length).toBe(0);
        expect(finished.documentFormat).toBe("cbor");
        expect(finished.cryptainerSuffix).toBe(".flightbox");
        const remainingFileBytes = finished.remainingFileBytes!;
        expect(remainingFileBytes).toBeInstanceOf(Uint8Array);
        const contents = chunkContentsOf(chunkOutputs, remainingFileBytes, finished.document);
        expect(concatenate(contents).length).toBeGreaterThanOrEqual(70_006);
        // The head is available in every state, as a new array each time
        expectSameBytes(encryptor.flightboxFileHead!, head, "head after close");
        expect(encryptor.flightboxFileHead).not.toBe(encryptor.flightboxFileHead);
    });

    it("answers the getters in every state (spec \"Getters of a flightbox file encryptor\")", () => {
        const profile = loadGoldenProfile();
        const encryptor = CryptainerEncryptor.createFlightboxFile(profile);
        for (let step = 0; step < 3; step++) {
            expect(encryptor.isFlightboxFile).toBe(true);
            expect(encryptor.isOffloaded).toBe(true);
            expect(encryptor.documentFormat).toBe("cbor");
            if (step === 0) encryptor.finalizeCryptainer();
            if (step === 1) encryptor.close();
        }
        for (const other of [CryptainerEncryptor.createInline(profile), CryptainerEncryptor.createOffloaded(profile)]) {
            expect(other.isFlightboxFile).toBe(false);
            expect(other.flightboxFileHead).toBeNull();
            expect(other.finalizeCryptainer().remainingFileBytes).toBeNull();
            other.close();
        }
        profile.close();
    });

    it("writes one 16-byte chunk per AES_CBC block produced (spec \"Block cipher outputs\")", () => {
        const profile = loadGoldenProfile(SINGLE_LAYER_PROFILE);
        const payload = generatedPayload(1 + 15 + 16 + 17);
        const chunks = [payload.subarray(0, 1), payload.subarray(1, 16), payload.subarray(16, 32), payload.subarray(32)];
        const result = runFlightboxFileEncryptor(createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED), chunks);
        expect(result.chunkOutputs.map((output) => output.length)).toEqual([0, 17, 17, 17]);
        const contents = chunkContentsOf(result.chunkOutputs, result.finished.remainingFileBytes!, result.finished.document);
        expect(contents.map((content) => content.length)).toEqual([16, 16, 16, 16]);
        profile.close();
    });

    it("is the offloaded WA-CBOR encryptor of the same seed, framed (spec \"Same seed, both layouts\")", () => {
        const profile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const metadata = CryptainerMetadata.of(METADATA_TREES["non_ascii"]!());
        const chunks = splitPayload(generatedPayload(100_003), 4093);
        const flightbox = runFlightboxFileEncryptor(createDeterministicFlightboxFileEncryptor(profile, metadata, undefined, SEED), chunks);
        const offloaded = runEncryptor(createDeterministicEncryptor(profile, "offloaded", metadata, { documentFormat: "cbor" }, SEED), chunks);
        expectSameBytes(flightbox.finished.document, offloaded.finished.document, "tail");
        const contents = chunkContentsOf(flightbox.chunkOutputs, flightbox.finished.remainingFileBytes!, flightbox.finished.document);
        expectSameBytes(concatenate(contents), offloaded.payloadCiphertext, "chunk contents");
        profile.close();
    });

    it("gives the same file whatever the slice size and the pieces of a chunk (spec \"Internal buffer sizes do not change the bytes\")", () => {
        const profile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const chunks = splitPayload(generatedPayload(200_000), 65_539);
        const reference = runFlightboxFileEncryptor(createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED), chunks);
        for (const payloadProcessingSliceSize of [16, 4112, 1 << 20]) {
            const result = runFlightboxFileEncryptor(
                createDeterministicFlightboxFileEncryptor(profile, undefined, { payloadProcessingSliceSize, documentFormat: "cbor" }, SEED),
                chunks,
            );
            expectSameBytes(result.file, reference.file, `slice size ${payloadProcessingSliceSize}`);
        }
        profile.close();
    });

    it("calls no code of the caller: chunks are read from the arrays themselves (spec \"No commit inside the module\")", () => {
        const profile = loadGoldenProfile();
        const payload = generatedPayload(1000);
        class Trapped extends Uint8Array {
            override get length(): number {
                throw new Error("caller code called");
            }
            override subarray(): Uint8Array {
                throw new Error("caller code called");
            }
        }
        const expected = runFlightboxFileEncryptor(createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED), [payload]);
        const result = runFlightboxFileEncryptor(
            createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED),
            [Trapped.from(payload)],
        );
        expectSameBytes(result.file, expected.file, "file");
        profile.close();
    });

    it("refuses Extended JSON, and takes WA-CBOR by default (spec \"WA-CBOR documents only\")", () => {
        const profile = loadGoldenProfile();
        expectFlightboxError(
            () => CryptainerEncryptor.createFlightboxFile(profile, undefined, { documentFormat: "json" }),
            "INVALID_ARGUMENT",
            "options.documentFormat",
        );
        expectFlightboxError(
            () => createDeterministicFlightboxFileEncryptor(profile, undefined, { documentFormat: "json" }, SEED),
            "INVALID_ARGUMENT",
            "options.documentFormat",
        );
        expectFlightboxError(
            () => CryptainerEncryptor.createFlightboxFile(profile, undefined, { ciphertextLocation: "offloaded" } as never),
            "INVALID_ARGUMENT",
            "options.ciphertextLocation",
        );
        expectFlightboxError(() => CryptainerEncryptor.createFlightboxFile({} as never), "INVALID_ARGUMENT", "profile");
        expectFlightboxError(
            () => CryptainerEncryptor.createFlightboxFile(profile, { device: "fb-07" } as never),
            "INVALID_ARGUMENT",
            "metadata",
        );
        const withDefault = runFlightboxFileEncryptor(createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED), []);
        const withCbor = runFlightboxFileEncryptor(
            createDeterministicFlightboxFileEncryptor(profile, undefined, { documentFormat: "cbor" }, SEED),
            [],
        );
        expectSameBytes(withCbor.file, withDefault.file, "file");
        profile.close();
    });

    it("refuses every call after finalization or close, and after an error", () => {
        const profile = loadGoldenProfile();
        const finalized = CryptainerEncryptor.createFlightboxFile(profile);
        finalized.finalizeCryptainer();
        expectFlightboxError(() => finalized.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        expectFlightboxError(() => finalized.finalizeCryptainer(), "WRONG_STATE");
        finalized.close();
        const failed = CryptainerEncryptor.createFlightboxFile(profile);
        expectFlightboxError(() => failed.encryptChunk("text" as never), "INVALID_ARGUMENT");
        expectFlightboxError(() => failed.finalizeCryptainer(), "WRONG_STATE");
        failed.close();
        expectFlightboxError(() => failed.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        profile.close();
    });
});

describe("flightbox file names", () => {
    it("strip .flightbox in any letter case, and name the flightbox file (spec \"Normalization and flightbox file name\")", () => {
        expect(FLIGHTBOX_FILE_SUFFIX).toBe(".flightbox");
        expect(TEMPORARY_FILE_SUFFIX).toBe("~");
        expect(normalizeCryptainerBasename("Clip.FlightBox")).toBe("Clip");
        expect(flightboxFileName(normalizeCryptainerBasename("Clip.FlightBox"))).toBe("Clip.flightbox");
        expect(flightboxFileName("Clip.CRYPT")).toBe("Clip.flightbox");
        expect(flightboxFileName("clip.crypt.json")).toBe("clip.flightbox");
        expect(flightboxFileName("clip.flightbox.flightbox")).toBe("clip.flightbox.flightbox");
        expect(cryptainerFileName("clip.FLIGHTBOX", "cbor")).toBe("clip.crypt.cbor");
        expect(normalizeCryptainerBasename("clip.flightbox~")).toBe("clip.flightbox~");
        expectFlightboxError(() => flightboxFileName(3 as never), "INVALID_ARGUMENT", "basename");
    });
});
