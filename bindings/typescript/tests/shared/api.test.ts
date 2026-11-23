// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The encryptor API, the errors and the lifecycle (specs "TypeScript encryptor API", "Lifecycle and resource
// release", "TypeScript errors"), in every runtime and engine.

import { beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    DeviceProfile,
    FLIGHTBOX_ERROR_KINDS,
    FlightboxError,
    OFFLOADED_PAYLOAD_SUFFIX,
    encryptPayloadInOneCall,
    initFlightbox,
    isFlightboxInitialized,
    isFlightboxTerminated,
} from "#flightbox-test-build";
import { createDeterministicEncryptor } from "#flightbox-test-build/testing";
import {
    ALL_PAYLOAD_ALGOS_PROFILE,
    SAMPLES,
    SINGLE_LAYER_PROFILE,
    TEST_PROFILES,
    decodeBase64,
    decodeHex,
    expectFlightboxError,
    expectSameBytes,
    generatedPayload,
    goldenProfile,
    runEncryptor,
    splitPayload,
} from "./helpers.ts";

const SEED = 20261122n;

beforeAll(async () => {
    await initFlightbox();
});

function loadGoldenProfile(name = SINGLE_LAYER_PROFILE): DeviceProfile {
    return DeviceProfile.load(goldenProfile(name));
}

describe("initialization", () => {
    it("is idempotent", async () => {
        const first = initFlightbox();
        expect(initFlightbox()).toBe(first);
        await first;
        expect(isFlightboxInitialized()).toBe(true);
        expect(isFlightboxTerminated()).toBe(false);
    });
});

describe("errors", () => {
    it("have the 17 categories of the Rust library, in its order", () => {
        expect(FLIGHTBOX_ERROR_KINDS).toEqual([
            "INVALID_ARGUMENT",
            "UNSUPPORTED_FORMAT",
            "DECODING_ERROR",
            "INVALID_PROFILE",
            "UNSUPPORTED_TYPE",
            "UNSUPPORTED_FEATURE",
            "UNSUPPORTED_SIGNATURE",
            "UNSUPPORTED_ALGORITHM",
            "MISSING_PUBLIC_KEY",
            "KEY_CONSTRAINT_VIOLATION",
            "NESTING_TOO_DEEP",
            "OUT_OF_MEMORY",
            "RANDOMNESS_FAILURE",
            "CRYPTO_BACKEND_FAILURE",
            "SINK_WRITE_FAILURE",
            "WRONG_STATE",
            "INTERNAL_ERROR",
        ]);
    });

    it("give each category its status name and a distinct description", () => {
        const descriptions = new Set<string>();
        for (const kind of FLIGHTBOX_ERROR_KINDS) {
            const error = new FlightboxError(kind, { location: "here", detail: "a detail" });
            expect(error).toBeInstanceOf(Error);
            expect(error.name).toBe("FlightboxError");
            expect(error.kind).toBe(kind);
            expect(error.statusName).toBe(`WA_STATUS_${kind}`);
            expect(error.description.length).toBeGreaterThan(0);
            expect(error.location).toBe("here");
            expect(error.instanceTerminated).toBe(false);
            expect(error.message).toContain(error.statusName);
            expect(error.message).toContain("here");
            expect(error.message).toContain("a detail");
            descriptions.add(error.description);
        }
        expect(descriptions.size).toBe(17);
    });

    it("convert each verdict of the device profile samples, with its location", () => {
        let rejected = 0;
        for (const sample of SAMPLES) {
            let thrown: unknown;
            try {
                DeviceProfile.load(decodeHex(sample.cbor)).close();
            } catch (error) {
                thrown = error;
            }
            const expectedStatuses = [sample.expected_status, sample.alternative_status];
            if (thrown === undefined) {
                expect(expectedStatuses, sample.name).toContain("WA_STATUS_OK");
                continue;
            }
            rejected++;
            expect(thrown, sample.name).toBeInstanceOf(FlightboxError);
            const error = thrown as FlightboxError;
            expect(expectedStatuses, `${sample.name}: ${error.message}`).toContain(error.statusName);
            expect(error.statusName).toBe(`WA_STATUS_${error.kind}`);
            expect(error.description).toBe(new FlightboxError(error.kind).description);
            if (sample.expected_location !== null && error.statusName === sample.expected_status) {
                expect(error.location, sample.name).toBe(sample.expected_location);
            }
        }
        expect(rejected).toBeGreaterThan(50);
    });

    it("name the category of a signature conf (spec \"Catching one category\")", () => {
        const sample = SAMPLES.find((candidate) => candidate.name === "ciphertext_signature")!;
        const error = expectFlightboxError(() => DeviceProfile.load(decodeHex(sample.cbor)), "UNSUPPORTED_SIGNATURE");
        expect(error.statusName).toBe("WA_STATUS_UNSUPPORTED_SIGNATURE");
    });

    it("carry the location of a missing public key (spec \"Error location\")", () => {
        const fixture = TEST_PROFILES["missing_second_key"]!;
        expectFlightboxError(
            () => DeviceProfile.load(decodeBase64(fixture.cbor_base64)),
            "MISSING_PUBLIC_KEY",
            "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]",
        );
    });

    it("refuse profile bytes that are not a Uint8Array", () => {
        const bytes = goldenProfile(SINGLE_LAYER_PROFILE);
        for (const wrong of [bytes.buffer, new DataView(bytes.buffer), "profile", null, undefined, [1, 2]]) {
            expectFlightboxError(() => DeviceProfile.load(wrong as never), "INVALID_ARGUMENT", "bytes");
        }
    });
});

describe("the encryptor", () => {
    it("encrypts offloaded chunks, owned by the caller, in each document format", () => {
        const profile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const payload = generatedPayload(1 << 20);
        for (const documentFormat of ["json", "cbor"] as const) {
            const encryptor = CryptainerEncryptor.create(profile, { documentFormat, ciphertextLocation: "offloaded" });
            const result = runEncryptor(encryptor, splitPayload(payload, 4096));
            for (const output of [...result.chunkOutputs, result.finished.remainingPayloadCiphertext, result.finished.cryptainer]) {
                expect(output).toBeInstanceOf(Uint8Array);
                expect(output.byteOffset).toBe(0);
                expect(output.buffer.byteLength).toBe(output.length);
            }
            expect(result.finished.documentFormat).toBe(documentFormat);
            expect(result.finished.cryptainerSuffix).toBe(`.crypt.${documentFormat}`);
            // Payload ciphertext of every layer is at least the payload
            expect(result.payloadCiphertext.length).toBeGreaterThan(payload.length);
        }
        profile.close();
    });

    it("gives empty chunk outputs inline, and accepts empty chunks", () => {
        const profile = loadGoldenProfile();
        const encryptor = CryptainerEncryptor.create(profile);
        expect(encryptor.encryptChunk(new Uint8Array(0)).length).toBe(0);
        expect(encryptor.encryptChunk(generatedPayload(70000)).length).toBe(0);
        const finished = encryptor.finalize();
        expect(finished.remainingPayloadCiphertext.length).toBe(0);
        expect(finished.documentFormat).toBe("json");
        expect(new TextDecoder().decode(finished.cryptainer.subarray(0, 1))).toBe("{");
        encryptor.close();
        profile.close();
    });

    it("encrypts exactly the viewed bytes of views with offsets (spec \"Views and subclasses\")", () => {
        const profile = loadGoldenProfile();
        const payload = generatedPayload(300_000);
        const backing = new Uint8Array(payload.length + 1000);
        backing.set(payload, 517);
        const view = backing.subarray(517, 517 + payload.length);
        const options = { documentFormat: "cbor" as const, ciphertextLocation: "offloaded" as const };
        const fromView = runEncryptor(createDeterministicEncryptor(profile, options, SEED), [view]);
        const fromFresh = runEncryptor(createDeterministicEncryptor(profile, options, SEED), [payload.slice()]);
        const inPieces = runEncryptor(
            createDeterministicEncryptor(profile, options, SEED),
            [view.subarray(0, 65537), view.subarray(65537, 65540), view.subarray(65540)],
        );
        expectSameBytes(fromView.finished.cryptainer, fromFresh.finished.cryptainer, "cryptainer");
        expectSameBytes(fromView.payloadCiphertext, fromFresh.payloadCiphertext, "payload ciphertext");
        expectSameBytes(inPieces.payloadCiphertext, fromFresh.payloadCiphertext, "payload ciphertext in pieces");
        profile.close();
    });

    // Review of 2026-11-23: a Proxy of a Uint8Array passed the instanceof check, then threw from a property read
    // inside the module, which terminated the instance of the realm; a subclass overriding `length` had the
    // module encrypt bytes of its scratch buffer after the array's own; one overriding `subarray` gave the internal
    // error
    it("reads the bytes of a chunk from the array itself, whatever its class overrides (spec \"Views and subclasses\")", () => {
        const profile = loadGoldenProfile();
        const payload = generatedPayload(100);
        class LyingLength extends Uint8Array {
            override get length(): number {
                return 10_000;
            }
        }
        class OverriddenSubarray extends Uint8Array {
            override subarray(): Uint8Array {
                throw new Error("overridden subarray");
            }
        }
        const options = { ciphertextLocation: "offloaded" as const };
        const expected = runEncryptor(createDeterministicEncryptor(profile, options, SEED), [payload]);
        for (const chunk of [LyingLength.from(payload), OverriddenSubarray.from(payload)]) {
            const result = runEncryptor(createDeterministicEncryptor(profile, options, SEED), [chunk]);
            expectSameBytes(result.payloadCiphertext, expected.payloadCiphertext, chunk.constructor.name);
            expectSameBytes(result.finished.cryptainer, expected.finished.cryptainer, chunk.constructor.name);
        }
        profile.close();
    });

    it("refuses a Proxy or a detached array as the invalid-argument error, the instance staying usable", () => {
        const profile = loadGoldenProfile();
        const detached = generatedPayload(64);
        structuredClone(detached.buffer, { transfer: [detached.buffer] });
        for (const wrong of [new Proxy(generatedPayload(64), {}), detached]) {
            const encryptor = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
            expectFlightboxError(() => encryptor.encryptChunk(wrong), "INVALID_ARGUMENT");
            expectFlightboxError(() => encryptor.encryptChunk(generatedPayload(1)), "WRONG_STATE");
            encryptor.close();
            expectFlightboxError(
                () => CryptainerEncryptor.create(profile, { metadata: { bytes: wrong } }),
                "INVALID_ARGUMENT",
                "metadata.bytes",
            );
            expectFlightboxError(
                () => CryptainerEncryptor.create(profile, { metadataCbor: wrong }),
                "INVALID_ARGUMENT",
                "options.metadataCbor",
            );
            expectFlightboxError(() => encryptPayloadInOneCall(profile, wrong), "INVALID_ARGUMENT", "payload");
            expectFlightboxError(() => DeviceProfile.load(wrong), "INVALID_ARGUMENT", "bytes");
        }
        expect(isFlightboxTerminated()).toBe(false);
        expect(encryptPayloadInOneCall(profile, generatedPayload(10)).length).toBeGreaterThan(10);
        profile.close();
    });

    it("refuses chunks that are not a Uint8Array, and is then failed (spec \"Wrong chunk type\")", () => {
        const profile = loadGoldenProfile();
        const bytes = generatedPayload(64);
        for (const wrong of [bytes.buffer, new DataView(bytes.buffer), new Uint16Array(32), "payload", undefined, [1]]) {
            const encryptor = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
            expectFlightboxError(() => encryptor.encryptChunk(wrong as never), "INVALID_ARGUMENT");
            expectFlightboxError(() => encryptor.encryptChunk(bytes), "WRONG_STATE");
            expectFlightboxError(() => encryptor.finalize(), "WRONG_STATE");
            encryptor.close();
        }
        profile.close();
    });

    it("refuses a profile that is not a DeviceProfile", () => {
        expectFlightboxError(() => CryptainerEncryptor.create({} as never), "INVALID_ARGUMENT", "profile");
    });
});

describe("the lifecycle", () => {
    it("refuses a chunk after finalization (spec \"Chunk after finalization\")", () => {
        const profile = loadGoldenProfile();
        const encryptor = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
        encryptor.encryptChunk(generatedPayload(100));
        encryptor.finalize();
        expectFlightboxError(() => encryptor.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        expectFlightboxError(() => encryptor.finalize(), "WRONG_STATE");
        encryptor.close();
        encryptor.close();
        expectFlightboxError(() => encryptor.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        profile.close();
    });

    it("refuses every call after close, which is idempotent in every state", () => {
        const profile = loadGoldenProfile();
        const fresh = CryptainerEncryptor.create(profile);
        fresh.close();
        fresh.close();
        expectFlightboxError(() => fresh.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        expectFlightboxError(() => fresh.finalize(), "WRONG_STATE");
        const fed = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
        fed.encryptChunk(generatedPayload(5000));
        fed.close();
        expectFlightboxError(() => fed.finalize(), "WRONG_STATE");
        profile.close();
        profile.close();
        expectFlightboxError(() => CryptainerEncryptor.create(profile), "WRONG_STATE");
    });

    it("keeps encryptors valid after their profile is closed (spec \"Profile closed first\")", () => {
        const options = { documentFormat: "cbor" as const, ciphertextLocation: "offloaded" as const };
        const payload = generatedPayload(10_000);
        const openProfile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const reference = runEncryptor(createDeterministicEncryptor(openProfile, options, SEED), [payload]);
        openProfile.close();
        const closedProfile = loadGoldenProfile(ALL_PAYLOAD_ALGOS_PROFILE);
        const encryptor = createDeterministicEncryptor(closedProfile, options, SEED);
        closedProfile.close();
        const result = runEncryptor(encryptor, [payload]);
        expectSameBytes(result.finished.cryptainer, reference.finished.cryptainer, "cryptainer");
        expectSameBytes(result.payloadCiphertext, reference.payloadCiphertext, "payload ciphertext");
    });

    it("defines [Symbol.dispose] exactly where the runtime has Symbol.dispose", () => {
        const profile = loadGoldenProfile();
        const encryptor = CryptainerEncryptor.create(profile);
        if (typeof Symbol.dispose === "symbol") {
            expect(typeof encryptor[Symbol.dispose]).toBe("function");
            encryptor[Symbol.dispose]();
            expectFlightboxError(() => encryptor.finalize(), "WRONG_STATE");
            profile[Symbol.dispose]();
            expectFlightboxError(() => CryptainerEncryptor.create(profile), "WRONG_STATE");
        } else {
            expect(Object.getOwnPropertySymbols(Object.getPrototypeOf(encryptor))).toEqual([]);
            encryptor.close();
            profile.close();
        }
    });
});

describe("the one-call helper", () => {
    it("gives the inline cryptainer of a whole payload", () => {
        const profile = loadGoldenProfile();
        const cryptainer = encryptPayloadInOneCall(profile, generatedPayload(5000), { documentFormat: "cbor" });
        expect(cryptainer).toBeInstanceOf(Uint8Array);
        expect(cryptainer.length).toBeGreaterThan(5000);
        expect(cryptainer.buffer.byteLength).toBe(cryptainer.length);
        expectFlightboxError(
            () => encryptPayloadInOneCall(profile, generatedPayload(1), { ciphertextLocation: "offloaded" } as never),
            "INVALID_ARGUMENT",
            "options.ciphertextLocation",
        );
        expectFlightboxError(() => encryptPayloadInOneCall(profile, "payload" as never), "INVALID_ARGUMENT");
        profile.close();
    });

    it("reads the options once, so that a second reading cannot make the encryptor offloaded", () => {
        // Review of 2026-11-23: the options were checked, then read again to create the encryptor; an offloaded
        // encryptor's payload ciphertext would be dropped, the cryptainer referring to a payload file never written
        const profile = loadGoldenProfile();
        let reads = 0;
        const options = {
            documentFormat: "cbor" as const,
            get ciphertextLocation(): undefined {
                reads++;
                return (reads === 1 ? undefined : "offloaded") as undefined;
            },
        };
        const cryptainer = encryptPayloadInOneCall(profile, generatedPayload(5000), options);
        profile.close();
        expect(reads).toBe(1);
        expect(cryptainer.length).toBeGreaterThan(5000);
    });

    it("exports the offloaded payload suffix of the library", () => {
        expect(OFFLOADED_PAYLOAD_SUFFIX).toBe(".payload");
    });
});
