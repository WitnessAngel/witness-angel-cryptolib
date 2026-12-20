// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Node.js file helper (spec "Node.js cryptainer files"); the decryption of its outputs by wacryptolib is in
// binding_outputs.test.ts.

import { existsSync } from "node:fs";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { encryptToFiles, normalizeCryptainerBasename } from "#flightbox-test-build/node";
import { createDeterministicEncryptor } from "#flightbox-test-build/testing";
import {
    SINGLE_LAYER_PROFILE,
    expectRejectedWith,
    expectSameBytes,
    generatedPayload,
    goldenProfile,
    runEncryptor,
} from "../shared/helpers.ts";

let directory: string;
let profile: DeviceProfile;

beforeAll(async () => {
    await initFlightbox();
});
beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "wa-flightbox-files-"));
    profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
});
afterEach(async () => {
    profile.close();
    await rm(directory, { recursive: true, force: true });
});

describe("the file helper", () => {
    it("normalizes the basename in any letter case", () => {
        for (const [given, expected] of [
            ["Clip.CRYPT", "Clip"],
            ["clip.crypt.json", "clip"],
            ["clip.Crypt.Cbor", "clip"],
            ["clip.crypt.cbor.crypt", "clip.crypt.cbor"],
            ["clip.json", "clip.json"],
            ["clip", "clip"],
        ]) {
            expect(normalizeCryptainerBasename(given!)).toBe(expected);
        }
    });

    it("writes the payload file, complete, before the cryptainer file (spec \"Files written in order\")", async () => {
        const payload = generatedPayload(200_000);
        const cryptainerPath = join(directory, "Clip.crypt.cbor");
        const payloadPath = cryptainerPath + ".payload";
        const observed: boolean[] = [];
        async function* chunks(): AsyncGenerator<Uint8Array> {
            for (let offset = 0; offset < payload.length; offset += 65536) {
                yield payload.subarray(offset, offset + 65536);
                observed.push(existsSync(payloadPath), existsSync(cryptainerPath));
            }
        }
        const files = await encryptToFiles({
            profile,
            input: chunks(),
            outputDirectory: directory,
            basename: "Clip.CRYPT",
            offloaded: true,
            options: { documentFormat: "cbor" },
        });
        expect(files.cryptainerPath).toBe(cryptainerPath);
        expect(files.payloadPath).toBe(payloadPath);
        expect(observed.filter((_, index) => index % 2 === 0).every(Boolean)).toBe(true);
        expect(observed.filter((_, index) => index % 2 === 1).some(Boolean)).toBe(false);
        expect((await readdir(directory)).sort()).toEqual(["Clip.crypt.cbor", "Clip.crypt.cbor.payload"]);
        expectSameBytes(new Uint8Array(await readFile(cryptainerPath)), files.finished.document, "cryptainer file");
        expect((await readFile(payloadPath)).length).toBeGreaterThan(payload.length);
    });

    it("reads a payload file and writes an inline cryptainer", async () => {
        const inputPath = join(directory, "payload.bin");
        await writeFile(inputPath, generatedPayload(100_001));
        const files = await encryptToFiles({
            profile, inputPath, outputDirectory: directory, basename: "inline.crypt.json", readChunkSize: 4096,
        });
        expect(files.payloadPath).toBeNull();
        expect(files.cryptainerPath).toBe(join(directory, "inline.crypt.json"));
        expect((await readdir(directory)).sort()).toEqual(["inline.crypt.json", "payload.bin"]);
    });

    it("leaves no partial file when reading fails midway (spec \"No partial files\")", async () => {
        async function* failing(): AsyncGenerator<Uint8Array> {
            yield generatedPayload(100_000);
            yield generatedPayload(100_000);
            throw new Error("the source broke");
        }
        const error = await expectRejectedWith(
            encryptToFiles({
                profile, input: failing(), outputDirectory: directory, basename: "broken",
                offloaded: true,
            }),
            "INVALID_ARGUMENT",
            "input",
        );
        expect((error.cause as Error).message).toBe("the source broke");
        expect(await readdir(directory)).toEqual([]);
    });

    it("leaves no partial file when a chunk is refused", async () => {
        await expectRejectedWith(
            encryptToFiles({
                profile, input: [generatedPayload(10), "text" as never], outputDirectory: directory, basename: "refused",
                offloaded: true, options: { documentFormat: "cbor" },
            }),
            "INVALID_ARGUMENT",
        );
        expect(await readdir(directory)).toEqual([]);
    });

    it("refuses an existing output before encrypting, leaving it unchanged (spec \"Existing output refused\")", async () => {
        for (const existingName of ["kept.crypt.cbor", "kept.crypt.cbor.payload"]) {
            const existingPath = join(directory, existingName);
            await writeFile(existingPath, "existing");
            let pulled = false;
            async function* chunks(): AsyncGenerator<Uint8Array> {
                pulled = true;
                yield generatedPayload(10);
            }
            const error = await expectRejectedWith(
                encryptToFiles({
                    profile, input: chunks(), outputDirectory: directory, basename: "kept",
                    offloaded: true, options: { documentFormat: "cbor" },
                }),
                "SINK_WRITE_FAILURE",
            );
            expect((error.cause as { code: string }).code).toBe("EEXIST");
            expect(pulled).toBe(false);
            expect(await readdir(directory)).toEqual([existingName]);
            expect(await readFile(existingPath, "utf8")).toBe("existing");
            await rm(existingPath);
        }
    });

    it("refuses wrong parameters", async () => {
        const base = { profile, outputDirectory: directory, basename: "x" };
        await expectRejectedWith(encryptToFiles(base), "INVALID_ARGUMENT", "inputPath");
        await expectRejectedWith(
            encryptToFiles({ ...base, input: [], inputPath: "a" }),
            "INVALID_ARGUMENT",
            "inputPath",
        );
        await expectRejectedWith(
            encryptToFiles({ ...base, inputPath: join(directory, "missing.bin") }),
            "INVALID_ARGUMENT",
            "inputPath",
        );
        for (const basename of ["", ".crypt", "a/b", "a\\b", ".."]) {
            await expectRejectedWith(encryptToFiles({ ...base, basename, input: [] }), "INVALID_ARGUMENT", "basename");
        }
        await expectRejectedWith(
            encryptToFiles({ ...base, input: [], options: { documentFormat: "xml" as never } }),
            "INVALID_ARGUMENT",
            "options.documentFormat",
        );
        expect(await readdir(directory)).toEqual([]);
    });

    // Review of 2026-11-23: the options were read after the first await, then read again to create the encryptor,
    // so that the file names and the encryptor could disagree; an inline reading followed by an offloaded one lost
    // the payload ciphertext, the helper reporting success
    it("creates the encryptor from the same reading of the options as the file names", async () => {
        let reads = 0;
        let offloadedReads = 0;
        const parameters = {
            profile, input: [generatedPayload(50_000)], outputDirectory: directory, basename: "once",
            get offloaded(): boolean {
                offloadedReads++;
                return offloadedReads !== 1;
            },
            options: {
                get documentFormat(): "json" | "cbor" {
                    reads++;
                    return reads === 1 ? "json" : "cbor";
                },
            },
        };
        const files = await encryptToFiles(parameters);
        expect(reads).toBe(1);
        expect(offloadedReads).toBe(1);
        expect(files.cryptainerPath).toBe(join(directory, "once.crypt.json"));
        expect(files.finished.documentFormat).toBe("json");
        expect(files.payloadPath).toBeNull();
        expect(files.finished.remainingPayloadCiphertext.length).toBe(0);
        // The inline cryptainer holds the payload ciphertext
        expect((await readFile(files.cryptainerPath)).length).toBeGreaterThan(50_000);
    });

    it("follows the options as they were at the call, not as changed while it runs", async () => {
        const options: { documentFormat: "json" | "cbor" } = { documentFormat: "json" };
        const parameters = {
            profile, input: [generatedPayload(1000)], outputDirectory: directory, basename: "asked", offloaded: false,
            options,
        };
        const running = encryptToFiles(parameters);
        options.documentFormat = "cbor";
        parameters.offloaded = true;
        const files = await running;
        expect(files.cryptainerPath).toBe(join(directory, "asked.crypt.json"));
        expect(files.payloadPath).toBeNull();
        expect(files.finished.documentFormat).toBe("json");
        expect(await readdir(directory)).toEqual(["asked.crypt.json"]);
    });

    it("closes the payload source when the encryption stops early", async () => {
        let closed = false;
        async function* chunks(): AsyncGenerator<Uint8Array> {
            try {
                yield generatedPayload(10);
                yield "text" as never;
                yield generatedPayload(10);
            } finally {
                closed = true;
            }
        }
        await expectRejectedWith(
            encryptToFiles({ profile, input: chunks(), outputDirectory: directory, basename: "stopped" }),
            "INVALID_ARGUMENT",
        );
        expect(closed).toBe(true);
        expect(await readdir(directory)).toEqual([]);
    });

    it.runIf(process.platform === "win32")("refuses a basename with a colon on Windows (an alternate data stream)", async () => {
        await expectRejectedWith(
            encryptToFiles({ profile, input: [], outputDirectory: directory, basename: "x:stream" }),
            "INVALID_ARGUMENT",
            "basename",
        );
        expect(await readdir(directory)).toEqual([]);
    });
});

describe("Node.js buffers", () => {
    it("are encrypted as the bytes they view (spec \"Views and subclasses\")", () => {
        const payload = generatedPayload(50_000);
        const pooled = Buffer.concat([Buffer.alloc(13), Buffer.from(payload)]).subarray(13);
        const options = { documentFormat: "cbor" } as const;
        const fromBuffer = runEncryptor(createDeterministicEncryptor(profile, "offloaded", undefined, options, 5n), [pooled]);
        const fromArray = runEncryptor(createDeterministicEncryptor(profile, "offloaded", undefined, options, 5n), [payload]);
        expectSameBytes(fromBuffer.finished.document, fromArray.finished.document, "cryptainer");
        expectSameBytes(fromBuffer.payloadCiphertext, fromArray.payloadCiphertext, "payload ciphertext");
    });
});
