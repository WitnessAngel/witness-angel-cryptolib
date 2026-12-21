// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Limits, options and metadata as JavaScript values (specs "Limits and options as typed objects" and "Metadata as
// JavaScript values"), in every runtime and engine.

import { beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    CryptainerMetadata,
    DEFAULT_ENCRYPTOR_LIMITS,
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

function deterministicCryptainer(
    profile: DeviceProfile,
    options: EncryptorOptions | undefined,
    metadata?: CryptainerMetadata,
): Uint8Array {
    return runEncryptor(createDeterministicEncryptor(profile, "inline", metadata, options, SEED), [generatedPayload(3000)])
        .finished.document;
}

describe("limits and options", () => {
    it("default to the values of the Rust library (spec \"Defaults\")", () => {
        expect(DEFAULT_ENCRYPTOR_LIMITS).toEqual({ maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 4096 });
        expect(DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE).toBe(4096);
        const bytes = goldenProfile(SINGLE_LAYER_PROFILE);
        const byDefault = DeviceProfile.load(bytes);
        const explicit = DeviceProfile.load(bytes, { maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 4096 });
        const defaultCryptainer = deterministicCryptainer(byDefault, undefined);
        expectSameBytes(deterministicCryptainer(byDefault, {}), defaultCryptainer, "empty options");
        expectSameBytes(
            deterministicCryptainer(explicit, { documentFormat: "json", payloadProcessingSliceSize: 4096 }),
            defaultCryptainer,
            "explicit defaults",
        );
        expect(new TextDecoder().decode(defaultCryptainer.subarray(0, 1))).toBe("{");
        byDefault.close();
        explicit.close();
    });

    it("refuse a CBOR depth above the format maximum (spec \"CBOR depth above the format maximum\")", () => {
        expectFlightboxError(
            () => DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE), { maxCborNestingDepth: 65 }),
            "INVALID_ARGUMENT",
            "limits.maxCborNestingDepth",
        );
    });

    it("refuse limits outside the Rust ranges, or not integers, naming the field", () => {
        const bytes = goldenProfile(SINGLE_LAYER_PROFILE);
        const refused: [object, string][] = [
            [{ maxCborNestingDepth: 7 }, "limits.maxCborNestingDepth"],
            [{ maxCborNestingDepth: 8.5 }, "limits.maxCborNestingDepth"],
            [{ maxCborNestingDepth: "16" }, "limits.maxCborNestingDepth"],
            [{ maxKeyCipherNestingDepth: 0 }, "limits.maxKeyCipherNestingDepth"],
            [{ maxKeyCipherNestingDepth: 65 }, "limits.maxKeyCipherNestingDepth"],
            [{ maxKeyCipherNestingDepth: 8n }, "limits.maxKeyCipherNestingDepth"],
            [{ maxRsaModulusBits: 2040 }, "limits.maxRsaModulusBits"],
            [{ maxRsaModulusBits: 2052 }, "limits.maxRsaModulusBits"],
            [{ maxRsaModulusBits: 8200 }, "limits.maxRsaModulusBits"],
            [{ maxRsaModulusBits: Number.NaN }, "limits.maxRsaModulusBits"],
        ];
        for (const [limits, location] of refused) {
            expectFlightboxError(() => DeviceProfile.load(bytes, limits as never), "INVALID_ARGUMENT", location);
        }
        expectFlightboxError(() => DeviceProfile.load(bytes, 8 as never), "INVALID_ARGUMENT", "limits");
        // The bounds themselves are accepted
        for (const limits of [
            { maxCborNestingDepth: 8, maxKeyCipherNestingDepth: 1, maxRsaModulusBits: 2048 },
            { maxKeyCipherNestingDepth: 64, maxRsaModulusBits: 8192 },
        ]) {
            DeviceProfile.load(bytes, limits).close();
        }
    });

    it("refuse options outside the Rust ranges, naming the field, before any random draw", () => {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        const refused: [object, string][] = [
            [{ documentFormat: "xml" }, "options.documentFormat"],
            [{ documentFormat: "JSON" }, "options.documentFormat"],
            [{ payloadProcessingSliceSize: 0 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: 17 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: 4096.5 }, "options.payloadProcessingSliceSize"],
            [{ payloadProcessingSliceSize: -16 }, "options.payloadProcessingSliceSize"],
        ];
        for (const [options, location] of refused) {
            expectFlightboxError(() => CryptainerEncryptor.createInline(profile, undefined, options as never), "INVALID_ARGUMENT", location);
            expectFlightboxError(() => CryptainerEncryptor.createOffloaded(profile, undefined, options as never), "INVALID_ARGUMENT", location);
            expectFlightboxError(
                () => deterministicRandomDraws(profile, "inline", undefined, options as never, SEED),
                "INVALID_ARGUMENT",
                location,
            );
        }
        expectFlightboxError(() => CryptainerEncryptor.createInline(profile, undefined, "cbor" as never), "INVALID_ARGUMENT", "options");
        CryptainerEncryptor.createInline(profile, undefined, { payloadProcessingSliceSize: 16 }).close();
        profile.close();
    });
});

describe("metadata as JavaScript values", () => {
    /** An encryptor with the metadata of `tree`, converted by CryptainerMetadata.of first. */
    function create(tree: unknown, limits?: object): CryptainerEncryptor {
        const metadata = CryptainerMetadata.of(tree as MetadataMap);
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE), limits);
        try {
            return createDeterministicEncryptor(profile, "inline", metadata, undefined, SEED);
        } finally {
            profile.close();
        }
    }

    function cryptainerWith(metadata: CryptainerMetadata): Uint8Array {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        try {
            return deterministicCryptainer(profile, { documentFormat: "cbor" }, metadata);
        } finally {
            profile.close();
        }
    }

    function cryptainerOf(tree: unknown): Uint8Array {
        return cryptainerWith(CryptainerMetadata.of(tree as MetadataMap));
    }

    it("is refused when built, before any encryptor exists (spec \"Metadata refused when built\")", () => {
        expectFlightboxError(() => CryptainerMetadata.of({ stats: { ratio: 1.5 } }), "UNSUPPORTED_TYPE", "metadata.stats.ratio");
        expectFlightboxError(() => CryptainerMetadata.fromWaCbor([0xa0] as never), "INVALID_ARGUMENT", "bytes");
        // Built once, the WA-CBOR form is kept: later changes to the tree do not change it
        const tree: Record<string, number> = { a: 1 };
        const metadata = CryptainerMetadata.of(tree);
        tree["a"] = 2;
        expectSameBytes(metadata.toWaCbor(), Uint8Array.of(0xa1, 0x61, 0x61, 0x01), "WA-CBOR form");
        // A copy each time
        metadata.toWaCbor()[0] = 0;
        expectSameBytes(metadata.toWaCbor(), Uint8Array.of(0xa1, 0x61, 0x61, 0x01), "WA-CBOR form after a change of a copy");
    });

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
        const fromObject = cryptainerOf(Object.fromEntries(entries));
        const fromMap = cryptainerOf(new Map(entries.slice().reverse()));
        const fromNestedMap = cryptainerOf(
            Object.fromEntries([
                ...entries.slice(0, 4),
                ["nested", new Map<string, unknown>([["a", [true]], ["b", 1]])],
            ]),
        );
        expectSameBytes(fromMap, fromObject, "Map against object");
        expectSameBytes(fromNestedMap, fromObject, "nested Map against nested object");
        // Integers given as numbers or as bigints, and -0, are the same
        expectSameBytes(
            cryptainerOf({ a: 0, b: 7n }),
            cryptainerOf({ a: -0, b: 7 }),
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
        runEncryptor(create(nested(7), { maxCborNestingDepth: 8 }), []);
        // Built under the largest depth, the metadata meets the limit of the profile at creation, which locates the
        // first map beyond it
        const deeperPath = (levels: number) => ["metadata", ...Array<string>(levels).fill("deeper")].join(".");
        expectFlightboxError(
            () => create(nested(8), { maxCborNestingDepth: 8 }),
            "NESTING_TOO_DEEP",
            deeperPath(7),
        );
        runEncryptor(create(nested(63)), []);
        expectFlightboxError(() => create(nested(64)), "NESTING_TOO_DEEP", deeperPath(63));
    });

    it("applies the rules of the Rust library to both forms, when built", () => {
        // A map at the top, in both forms, is a rule of the library: its invalid-profile error
        expectFlightboxError(() => CryptainerMetadata.of([1, 2] as never), "INVALID_PROFILE", "metadata");
        expectFlightboxError(() => CryptainerMetadata.fromWaCbor(Uint8Array.of(0x82, 0x01, 0x02)), "INVALID_PROFILE", "metadata");
        expectFlightboxError(() => CryptainerMetadata.fromWaCbor(Uint8Array.of(0xa1, 0x61)), "DECODING_ERROR", "metadata");
        // A single-key map whose key is an Extended JSON keyword: refused by the WA-CBOR decoder of the library, as
        // in the Java and Swift bindings, whose metadata is WA-CBOR too
        expectFlightboxError(() => CryptainerMetadata.of({ inner: { $uuid: "x" } }), "DECODING_ERROR", "metadata");
        // WA-CBOR metadata gives the same bytes as its tree
        expectSameBytes(
            cryptainerWith(CryptainerMetadata.fromWaCbor(Uint8Array.of(0xa1, 0x61, 0x61, 0x01))),
            cryptainerOf({ a: 1 }),
            "WA-CBOR against tree",
        );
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
