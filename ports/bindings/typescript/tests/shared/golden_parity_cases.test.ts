// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The golden parity cases of ports/bindings/golden_parity_cases/cases.json through the TypeScript API of the test
// build, in every runtime and engine (spec "Golden cases from TypeScript"); one case per profile also with its metadata
// given as a JavaScript tree.

import { beforeAll, describe, expect, it } from "vitest";
import { CryptainerMetadata, DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { createDeterministicEncryptor } from "#flightbox-test-build/testing";
import {
    GOLDEN_CASES,
    METADATA_TREES,
    decodeBase64,
    expectSameBytes,
    runEncryptor,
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

describe("golden cases", () => {
    it("cover the 48 cases of cases.json", () => {
        expect(GOLDEN_CASES.length).toBe(48);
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
        (goldenCase) => goldenCase.metadata_name !== null && goldenCase.offloaded && goldenCase.document_format === "cbor",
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
