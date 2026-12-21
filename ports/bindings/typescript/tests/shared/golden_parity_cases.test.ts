// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The golden parity cases of ports/bindings/golden_parity_cases/cases.json through the TypeScript API of the test
// build, in every runtime and engine (spec "Golden cases from TypeScript"); one case per profile also with its metadata
// given as a JavaScript tree. The flightbox file cases are replayed as offloaded WA-CBOR cases, and as flightbox files
// compared byte for byte (spec "Golden flightbox replay").

import { beforeAll, describe, expect, it } from "vitest";
import { CryptainerMetadata, DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { createDeterministicEncryptor, createDeterministicFlightboxFileEncryptor } from "#flightbox-test-build/testing";
import {
    FLIGHTBOX_FILE_LABEL,
    GOLDEN_CASES,
    METADATA_TREES,
    chunkItemContent,
    concatenate,
    decodeBase64,
    decodeHex,
    expectSameBytes,
    runEncryptor,
    runFlightboxFileEncryptor,
    splitPayload,
    type GoldenCase,
} from "./helpers.ts";

beforeAll(async () => {
    await initFlightbox();
});

function replay(goldenCase: GoldenCase, chunkSize: number, metadataAsTree: boolean): void {
    const profile = DeviceProfile.load(decodeBase64(goldenCase.profile_cbor_base64));
    try {
        const metadata = goldenCase.metadata_cbor_base64 === null
            ? undefined
            : metadataAsTree
              ? CryptainerMetadata.of(METADATA_TREES[goldenCase.metadata_name!]!())
              : CryptainerMetadata.fromWaCbor(decodeBase64(goldenCase.metadata_cbor_base64));
        const encryptor = createDeterministicEncryptor(
            profile,
            goldenCase.offloaded ? "offloaded" : "inline",
            metadata,
            { documentFormat: goldenCase.document_format },
            BigInt(goldenCase.seed),
            BigInt(goldenCase.start_time),
        );
        expect(encryptor.documentFormat).toBe(goldenCase.document_format);
        expect(encryptor.isOffloaded).toBe(goldenCase.offloaded);
        const result = runEncryptor(encryptor, splitPayload(decodeBase64(goldenCase.payload_base64), chunkSize));
        const what = `${goldenCase.name}, chunks of ${chunkSize}${metadataAsTree ? ", metadata tree" : ""}`;
        expect(result.finished.documentFormat).toBe(goldenCase.document_format);
        expect(result.finished.cryptainerSuffix).toBe(`.crypt.${goldenCase.document_format}`);
        expectSameBytes(result.finished.document, decodeBase64(goldenCase.cryptainer_base64), `${what}: cryptainer`);
        expectSameBytes(
            result.payloadCiphertext,
            decodeBase64(goldenCase.payload_ciphertext_base64),
            `${what}: payload ciphertext`,
        );
        if (!goldenCase.offloaded) {
            expect(result.chunkOutputs.every((output) => output.length === 0)).toBe(true);
        }
    } finally {
        profile.close();
    }
}

/** Replay a flightbox file case: the bytes of the creation, the chunk calls and the finalization, end to end. */
function replayFlightboxFile(goldenCase: GoldenCase, chunkSize: number, metadataAsTree: boolean): void {
    const profile = DeviceProfile.load(decodeBase64(goldenCase.profile_cbor_base64));
    try {
        const metadata = goldenCase.metadata_cbor_base64 === null
            ? undefined
            : metadataAsTree
              ? CryptainerMetadata.of(METADATA_TREES[goldenCase.metadata_name!]!())
              : CryptainerMetadata.fromWaCbor(decodeBase64(goldenCase.metadata_cbor_base64));
        const encryptor = createDeterministicFlightboxFileEncryptor(
            profile, metadata, undefined, BigInt(goldenCase.seed), BigInt(goldenCase.start_time),
        );
        expect(encryptor.isFlightboxFile).toBe(true);
        expect(encryptor.isOffloaded).toBe(true);
        expect(encryptor.documentFormat).toBe("cbor");
        const result = runFlightboxFileEncryptor(encryptor, splitPayload(decodeBase64(goldenCase.payload_base64), chunkSize));
        const what = `${goldenCase.name}, chunks of ${chunkSize}${metadataAsTree ? ", metadata tree" : ""}`;
        expectSameBytes(result.file, decodeHex(goldenCase.flightbox_file_hex!), `${what}: flightbox file`);
        expectSameBytes(result.head.subarray(0, FLIGHTBOX_FILE_LABEL.length), FLIGHTBOX_FILE_LABEL, `${what}: label`);
        // The tail is the offloaded WA-CBOR document, and each chunk call gave one chunk item at most
        const tail = decodeBase64(goldenCase.cryptainer_base64);
        expectSameBytes(result.finished.document, tail, `${what}: tail`);
        const remainingFileBytes = result.finished.remainingFileBytes!;
        expectSameBytes(remainingFileBytes.subarray(remainingFileBytes.length - tail.length), tail, `${what}: end of the file`);
        expect(result.finished.remainingPayloadCiphertext.length).toBe(0);
        expect(result.finished.documentFormat).toBe("cbor");
        expect(result.finished.cryptainerSuffix).toBe(".flightbox");
        const lastChunk = remainingFileBytes.subarray(0, remainingFileBytes.length - tail.length);
        const chunkContents = [...result.chunkOutputs, lastChunk]
            .map(chunkItemContent)
            .filter((content) => content !== null);
        expectSameBytes(
            concatenate(chunkContents),
            decodeBase64(goldenCase.payload_ciphertext_base64),
            `${what}: chunk contents`,
        );
    } finally {
        profile.close();
    }
}

describe("golden cases", () => {
    it("cover the 69 cases of cases.json, 21 of them flightbox files", () => {
        expect(GOLDEN_CASES.length).toBe(69);
        expect(GOLDEN_CASES.filter((goldenCase) => goldenCase.flightbox_file_hex !== null).length).toBe(21);
    });

    for (const goldenCase of GOLDEN_CASES) {
        it(goldenCase.name, () => {
            for (const chunkSize of goldenCase.chunk_sizes) {
                replay(goldenCase, chunkSize, false);
            }
        });
    }

    // One case per profile with the metadata as a JavaScript tree: the offloaded WA-CBOR case with metadata
    const treeCases = GOLDEN_CASES.filter(
        (goldenCase) => goldenCase.metadata_name !== null && goldenCase.offloaded && goldenCase.document_format === "cbor"
            && goldenCase.flightbox_file_hex === null,
    );
    it("give one tree case per profile", () => {
        expect(treeCases.length).toBe(6);
    });
    for (const goldenCase of treeCases) {
        it(`${goldenCase.name} with the metadata as a JavaScript tree`, () => {
            replay(goldenCase, 17, true);
        });
    }
});

describe("golden flightbox file cases", () => {
    const flightboxCases = GOLDEN_CASES.filter((goldenCase) => goldenCase.flightbox_file_hex !== null);
    for (const goldenCase of flightboxCases) {
        it(goldenCase.name, () => {
            for (const chunkSize of goldenCase.chunk_sizes) {
                replayFlightboxFile(goldenCase, chunkSize, false);
            }
        });
    }

    const treeCases = flightboxCases.filter((goldenCase) => goldenCase.metadata_name !== null);
    it("give one tree case per profile with flightbox file cases", () => {
        expect(treeCases.length).toBe(3);
    });
    for (const goldenCase of treeCases) {
        it(`${goldenCase.name} with the metadata as a JavaScript tree`, () => {
            replayFlightboxFile(goldenCase, goldenCase.chunk_sizes[0]!, true);
        });
    }
});
