// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Limits, options and metadata as JavaScript values (specs "Limits and options as typed objects" and "Metadata as
// JavaScript values"), in every runtime and engine.

import { beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    DEFAULT_LIMITS,
    DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE,
    DeviceProfile,
    FlightboxUuid,
    initFlightbox,
    type EncryptorOptions,
    type MetadataMap,
} from "#flightbox-test-build";
import { createDeterministicEncryptor, deterministicRandomDraws } from "#flightbox-test-build/testing";
import {
    SINGLE_LAYER_PROFILE,
    expectFlightboxError,
    expectSameBytes,
    generatedPayload,
    goldenProfile,
    runEncryptor,
} from "./helpers.ts";

const SEED = 7n;

beforeAll(async () => {
    await initFlightbox();
});

function deterministicCryptainer(profile: DeviceProfile, options: EncryptorOptions | undefined): Uint8Array {
    return runEncryptor(createDeterministicEncryptor(profile, options, SEED), [generatedPayload(3000)]).finished.cryptainer;
}

describe("limits and options", () => {
    it("default to the values of the Rust library (spec \"Defaults\")", () => {
        expect(DEFAULT_LIMITS).toEqual({ keyCipherNestingDepth: 8, cborNestingDepth: 64, rsaModulusMaxBits: 4096 });
        expect(DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE).toBe(4096);
        const bytes = goldenProfile(SINGLE_LAYER_PROFILE);
        const byDefault = DeviceProfile.load(bytes);
        const explicit = DeviceProfile.load(bytes, { keyCipherNestingDepth: 8, cborNestingDepth: 64, rsaModulusMaxBits: 4096 });
        const defaultCryptainer = deterministicCryptainer(byDefault, undefined);
        expectSameBytes(deterministicCryptainer(byDefault, {}), defaultCryptainer, "empty options");
        expectSameBytes(
            deterministicCryptainer(explicit, { documentFormat: "json", ciphertextLocation: "inline", payloadProcessingSliceSize: 4096 }),
            defaultCryptainer,
            "explicit defaults",
        );
        expect(new TextDecoder().decode(defaultCryptainer.subarray(0, 1))).toBe("{");
        byDefault.close();
        explicit.close();
    });

    it("refuse a CBOR depth above the format maximum (spec \"CBOR depth above the format maximum\")", () => {
        expectFlightboxError(
            () => DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE), { cborNestingDepth: 65 }),
            "INVALID_ARGUMENT",
            "limits.cborNestingDepth",
        );
    });

    it("refuse limits outside the Rust ranges, or not integers, naming the field", () => {
        const bytes = goldenProfile(SINGLE_LAYER_PROFILE);
        const refused: [object, string][] = [
            [{ cborNestingDepth: 7 }, "limits.cborNestingDepth"],
            [{ cborNestingDepth: 8.5 }, "limits.cborNestingDepth"],
            [{ cborNestingDepth: "16" }, "limits.cborNestingDepth"],
            [{ keyCipherNestingDepth: 0 }, "limits.keyCipherNestingDepth"],
            [{ keyCipherNestingDepth: 65 }, "limits.keyCipherNestingDepth"],
            [{ keyCipherNestingDepth: 8n }, "limits.keyCipherNestingDepth"],
            [{ rsaModulusMaxBits: 2040 }, "limits.rsaModulusMaxBits"],
            [{ rsaModulusMaxBits: 2052 }, "limits.rsaModulusMaxBits"],
            [{ rsaModulusMaxBits: 8200 }, "limits.rsaModulusMaxBits"],
            [{ rsaModulusMaxBits: Number.NaN }, "limits.rsaModulusMaxBits"],
        ];
        for (const [limits, location] of refused) {
            expectFlightboxError(() => DeviceProfile.load(bytes, limits as never), "INVALID_ARGUMENT", location);
        }
        expectFlightboxError(() => DeviceProfile.load(bytes, 8 as never), "INVALID_ARGUMENT", "limits");
        // The bounds themselves are accepted
        for (const limits of [
            { cborNestingDepth: 8, keyCipherNestingDepth: 1, rsaModulusMaxBits: 2048 },
            { keyCipherNestingDepth: 64, rsaModulusMaxBits: 8192 },
        ]) {
            DeviceProfile.load(bytes, limits).close();
        }
    });

    it("refuse options outside the Rust ranges, naming the field, before any random draw", () => {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        const refused: [object, string][] = [
            [{ documentFormat: "xml" }, "options.documentFormat"],
            [{ documentFormat: "JSON" }, "options.documentFormat"],
            [{ ciphertextLocation: "elsewhere" }, "options.ciphertextLocation"],
            [{ payloadProcessingSliceSize: 0 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: 17 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: 4096.5 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: -16 }, "options.payloadProcessingSliceSize"],
            [{ metadata: {}, metadataCbor: new Uint8Array([0xa0]) }, "options.metadataCbor"],
            [{ metadataCbor: [0xa0] }, "options.metadataCbor"],
        ];
        for (const [options, location] of refused) {
            expectFlightboxError(() => CryptainerEncryptor.create(profile, options as never), "INVALID_ARGUMENT", location);
            expectFlightboxError(
                () => deterministicRandomDraws(profile, options as never, SEED),
                "INVALID_ARGUMENT",
                location,
            );
        }
        expectFlightboxError(() => CryptainerEncryptor.create(profile, "cbor" as never), "INVALID_ARGUMENT", "options");
        CryptainerEncryptor.create(profile, { payloadProcessingSliceSize: 16 }).close();
        profile.close();
    });
});

describe("metadata as JavaScript values", () => {
    function create(metadata: unknown, limits?: object): CryptainerEncryptor {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE), limits);
        try {
            return createDeterministicEncryptor(profile, { metadata: metadata as MetadataMap }, SEED);
        } finally {
            profile.close();
        }
    }

    function cryptainerWith(options: EncryptorOptions): Uint8Array {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        try {
            return deterministicCryptainer(profile, { documentFormat: "cbor", ...options });
        } finally {
            profile.close();
        }
    }

    it("accepts every supported type", () => {
        const nullPrototype = Object.create(null) as Record<string, unknown>;
        nullPrototype["inner"] = 1;
        const metadata = {
            nothing: null,
            yes: true,
            no: false,
            small: -5,
            safe: Number.MAX_SAFE_INTEGER,
            minimum: -(2n ** 63n),
            maximum: 2n ** 63n - 1n,
            text: "Café ☕ \u{1f600}",
            bytes: Uint8Array.of(1, 2, 3),
            uuid: FlightboxUuid.fromString("0c0c0c0c-0000-4000-8000-0000000000ff"),
            list: [1, [2, [3]], {}],
            map: new Map<string, never>([["key", 1 as never]]),
            nullPrototype,
        };
        runEncryptor(create(metadata), [generatedPayload(10)]);
    });

    it("gives the same bytes for a Map in reverse order and an object (spec \"Map and object give the same bytes\")", () => {
        const entries: [string, unknown][] = [
            ["device_id", "fb-07"],
            ["sequence", 42],
            ["counter", 2n ** 40n],
            ["session", FlightboxUuid.fromString("12345678-1234-4234-8234-123456789abc")],
            ["nested", { b: 1, a: [true] }],
        ];
        const fromObject = cryptainerWith({ metadata: Object.fromEntries(entries) as MetadataMap });
        const fromMap = cryptainerWith({ metadata: new Map(entries.slice().reverse()) as MetadataMap });
        const fromNestedMap = cryptainerWith({
            metadata: Object.fromEntries([
                ...entries.slice(0, 4),
                ["nested", new Map<string, unknown>([["a", [true]], ["b", 1]])],
            ]) as MetadataMap,
        });
        expectSameBytes(fromMap, fromObject, "Map against object");
        expectSameBytes(fromNestedMap, fromObject, "nested Map against nested object");
        // Integers given as numbers or as bigints, and -0, are the same
        expectSameBytes(
            cryptainerWith({ metadata: { a: 0, b: 7n } }),
            cryptainerWith({ metadata: { a: -0, b: 7 } }),
            "numbers against bigints",
        );
    });

    it("refuses a float, naming its path (spec \"Float refused\")", () => {
        expectFlightboxError(() => create({ ratio: 0.5 }), "UNSUPPORTED_TYPE", "metadata.ratio");
        expectFlightboxError(
            () => create({ sensors: [{}, {}, { ratio: 0.5 }] }),
            "UNSUPPORTED_TYPE",
            "metadata.sensors[2].ratio",
        );
        expectFlightboxError(() => create({ "odd key": 1.5 }), "UNSUPPORTED_TYPE", 'metadata["odd key"]');
    });

    it("refuses the unsupported types", () => {
        const values: [string, unknown][] = [
            ["unsafe", 2 ** 53],
            ["nan", Number.NaN],
            ["infinity", Number.POSITIVE_INFINITY],
            ["above", 2n ** 63n],
            ["below", -(2n ** 63n) - 1n],
            ["undefined", undefined],
            ["function", () => 1],
            ["symbol", Symbol("s")],
            ["date", new Date(0)],
            ["buffer", new ArrayBuffer(4)],
            ["words", new Uint16Array(2)],
            ["set", new Set([1])],
            ["instance", new (class Point {})()],
            ["boxed", Object("text")],
        ];
        for (const [key, value] of values) {
            expectFlightboxError(() => create({ [key]: value }), "UNSUPPORTED_TYPE", `metadata.${key}`);
        }
    });

    it("refuses lone surrogates, holes, non-string Map keys and symbol keys as invalid arguments", () => {
        expectFlightboxError(() => create({ text: "a\ud800b" }), "INVALID_ARGUMENT", "metadata.text");
        expectFlightboxError(() => create({ text: "\udc00" }), "INVALID_ARGUMENT", "metadata.text");
        expectFlightboxError(() => create({ ["k\ud800"]: 1 }), "INVALID_ARGUMENT");
        // eslint-disable-next-line no-sparse-arrays
        expectFlightboxError(() => create({ list: [1, , 3] }), "INVALID_ARGUMENT", "metadata.list");
        expectFlightboxError(() => create(new Map<unknown, unknown>([[1, "one"]])), "INVALID_ARGUMENT", "metadata");
        expectFlightboxError(() => create({ [Symbol("key")]: 1 }), "INVALID_ARGUMENT", "metadata");
    });

    it("refuses a cyclic tree (spec \"Cyclic tree refused\") and trees deeper than the limit", () => {
        const cyclic: Record<string, unknown> = {};
        cyclic["self"] = cyclic;
        expectFlightboxError(() => create(cyclic), "NESTING_TOO_DEEP");
        const cyclicList: unknown[] = [];
        cyclicList.push(cyclicList);
        expectFlightboxError(() => create({ list: cyclicList }), "NESTING_TOO_DEEP");

        // With a CBOR depth of 8, metadata nests at most 7 levels of maps and arrays (the top map being the first)
        function nested(levels: number): Record<string, unknown> {
            let tree: Record<string, unknown> = {};
            for (let level = 1; level < levels; level++) tree = { deeper: tree };
            return tree;
        }
        runEncryptor(create(nested(7), { cborNestingDepth: 8 }), []);
        expectFlightboxError(() => create(nested(8), { cborNestingDepth: 8 }), "NESTING_TOO_DEEP");
        runEncryptor(create(nested(63)), []);
        expectFlightboxError(() => create(nested(64)), "NESTING_TOO_DEEP");
    });

    it("applies the rules of the Rust library to both forms", () => {
        // A map at the top, in both forms, is a rule of the library: its invalid-profile error
        expectFlightboxError(() => create([1, 2]), "INVALID_PROFILE");
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        expectFlightboxError(
            () => createDeterministicEncryptor(profile, { metadataCbor: Uint8Array.of(0x82, 0x01, 0x02) }, SEED),
            "INVALID_PROFILE",
        );
        expectFlightboxError(
            () => createDeterministicEncryptor(profile, { metadataCbor: Uint8Array.of(0xa1, 0x61) }, SEED),
            "DECODING_ERROR",
        );
        // A single-key map whose key is an Extended JSON keyword
        expectFlightboxError(() => createDeterministicEncryptor(profile, { metadata: { inner: { $uuid: "x" } } }, SEED), "INVALID_PROFILE");
        // WA-CBOR metadata gives the same bytes as its tree
        expectSameBytes(
            cryptainerWith({ metadataCbor: Uint8Array.of(0xa1, 0x61, 0x61, 0x01) }),
            cryptainerWith({ metadata: { a: 1 } }),
            "WA-CBOR against tree",
        );
        profile.close();
    });

    it("has a UUID class with string and byte forms", () => {
        const uuid = FlightboxUuid.fromString("12345678-1234-4234-8234-123456789ABC");
        expect(uuid.toString()).toBe("12345678-1234-4234-8234-123456789abc");
        expect(FlightboxUuid.fromBytes(uuid.toBytes()).toString()).toBe(uuid.toString());
        expect(uuid.toBytes().length).toBe(16);
        expectFlightboxError(() => FlightboxUuid.fromString("not a uuid"), "INVALID_ARGUMENT", "uuid");
        expectFlightboxError(() => FlightboxUuid.fromBytes(new Uint8Array(15)), "INVALID_ARGUMENT", "uuid");
    });
});
