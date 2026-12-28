// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Node.js file helper (specs "Node.js cryptainer files", "Node.js flightbox files"); the decryption of its
// outputs by wacryptolib is in binding_outputs.test.ts.

import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DeviceProfile, OFFLOADED_PAYLOAD_SUFFIX, initFlightbox } from "#flightbox-test-build";
import {
    cryptainerFileName,
    encryptToFiles,
    flightboxFileName,
    normalizeCryptainerBasename,
    type CryptainerLayout,
} from "#flightbox-test-build/node";
import { createDeterministicEncryptor } from "#flightbox-test-build/testing";
import {
    ALL_PAYLOAD_ALGOS_PROFILE,
    FLIGHTBOX_FILE_LABEL,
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
            ["Clip.FlightBox", "Clip"],
            ["clip.flightbox~", "clip.flightbox~"],
        ]) {
            expect(normalizeCryptainerBasename(given!)).toBe(expected);
        }
    });

    // "Caf\u00e9" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD)
    const nfcCafe = "Caf\u00e9";
    const nfdCafe = "Cafe\u0301";

    it("converts the basename to NFC before dropping its suffix", () => {
        for (const [given, expected] of [
            [`${nfdCafe}.CRYPT`, nfcCafe],
            [nfcCafe, nfcCafe],
            ["\u1112\u1161\u11ab", "\ud55c"], // Hangul conjoining jamo
            ["Tie\u0302\u0301ng Vie\u0323\u0302t", "Ti\u1ebfng Vi\u1ec7t"], // Stacked marks of Vietnamese
            ["\ufb01le\u00b2", "\ufb01le\u00b2"], // NFC, not NFKC
            [`\ud83d\ude00${nfdCafe}`, `\ud83d\ude00${nfcCafe}`], // A surrogate pair
            // An unpaired surrogate: not converted, never partially
            [`${nfdCafe}\ud800.crypt`, `${nfdCafe}\ud800`],
            [`\udc00${nfdCafe}`, `\udc00${nfdCafe}`],
        ]) {
            expect(normalizeCryptainerBasename(given!)).toBe(expected);
        }
    });

    it("gives the files NFC names in the directory given", async () => {
        const nfdDirectory = join(directory, "Re\u0301pertoire");
        await mkdir(nfdDirectory);
        const files = await encryptToFiles({
            profile,
            input: [generatedPayload(1000)],
            outputDirectory: nfdDirectory,
            basename: `${nfdCafe}.CRYPT`,
            layout: "offloaded",
            options: { documentFormat: "cbor" },
        });
        expect(files.cryptainerPath).toBe(join(nfdDirectory, `${nfcCafe}.crypt.cbor`));
        expect(files.payloadPath).toBe(join(nfdDirectory, `${nfcCafe}.crypt.cbor.payload`));
        expect((await readdir(nfdDirectory)).sort()).toEqual([`${nfcCafe}.crypt.cbor`, `${nfcCafe}.crypt.cbor.payload`]);
        expect(await readdir(directory)).toEqual(["Re\u0301pertoire"]);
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
            layout: "offloaded",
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
                layout: "offloaded",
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
                layout: "offloaded", options: { documentFormat: "cbor" },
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
                    layout: "offloaded", options: { documentFormat: "cbor" },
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
        for (const layout of ["flightbox", "Offloaded", true, null]) {
            await expectRejectedWith(encryptToFiles({ ...base, input: [], layout: layout as never }), "INVALID_ARGUMENT", "layout");
        }
        // The boolean of earlier versions, replaced by the layout (design D13)
        for (const offloaded of [true, false, undefined]) {
            await expectRejectedWith(
                encryptToFiles({ ...base, input: [], offloaded } as never),
                "INVALID_ARGUMENT",
                "offloaded",
            );
        }
        expect(await readdir(directory)).toEqual([]);
    });

    // Review of 2026-11-23: the options were read after the first await, then read again to create the encryptor,
    // so that the file names and the encryptor could disagree; an inline reading followed by an offloaded one lost
    // the payload ciphertext, the helper reporting success
    it("creates the encryptor from the same reading of the options as the file names", async () => {
        let reads = 0;
        let layoutReads = 0;
        const parameters = {
            profile, input: [generatedPayload(50_000)], outputDirectory: directory, basename: "once",
            get layout(): "inline" | "offloaded" {
                layoutReads++;
                return layoutReads === 1 ? "inline" : "offloaded";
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
        expect(layoutReads).toBe(1);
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
            profile, input: [generatedPayload(1000)], outputDirectory: directory, basename: "asked", layout: "inline" as "inline" | "offloaded",
            options,
        };
        const running = encryptToFiles(parameters);
        options.documentFormat = "cbor";
        parameters.layout = "offloaded";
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

    // Review finding TS-PAR-1: the stem checked was normalized again to name the files, so that a second typed
    // suffix was removed, clip.crypt.json.crypt giving clip.crypt.json and .crypt.crypt giving .crypt.json
    it("removes one typed suffix only, naming its files as the name functions do (spec \"Node.js helper file names\")", async () => {
        const layouts: [CryptainerLayout, "json" | "cbor"][] = [["inline", "json"], ["offloaded", "cbor"], ["flightboxFile", "cbor"]];
        // The names expected inline in Extended JSON, offloaded in WA-CBOR, and in the flightbox file layout
        const cases: [string, string[]][] = [
            ["clip.crypt.json.crypt", ["clip.crypt.json.crypt.json", "clip.crypt.json.crypt.cbor", "clip.crypt.json.flightbox"]],
            ["clip.crypt.crypt", ["clip.crypt.crypt.json", "clip.crypt.crypt.cbor", "clip.crypt.flightbox"]],
            ["clip.flightbox.crypt", ["clip.flightbox.crypt.json", "clip.flightbox.crypt.cbor", "clip.flightbox.flightbox"]],
            [".crypt.crypt", [".crypt.crypt.json", ".crypt.crypt.cbor", ".crypt.flightbox"]],
        ];
        let caseIndex = 0;
        for (const [basename, expectedNames] of cases) {
            for (const [layoutIndex, [layout, documentFormat]] of layouts.entries()) {
                const what = `${basename}, ${layout}`;
                const outputDirectory = join(directory, `case-${caseIndex++}`);
                await mkdir(outputDirectory);
                const files = await encryptToFiles({
                    profile, input: [generatedPayload(1000)], outputDirectory, basename, layout, options: { documentFormat },
                });
                const fileName = layout === "flightboxFile" ? flightboxFileName(basename) : cryptainerFileName(basename, documentFormat);
                expect(fileName, what).toBe(expectedNames[layoutIndex]);
                const payloadName = layout === "offloaded" ? fileName + OFFLOADED_PAYLOAD_SUFFIX : null;
                expect.soft(files.cryptainerPath, what).toBe(join(outputDirectory, fileName));
                expect.soft(files.payloadPath, what).toBe(payloadName === null ? null : join(outputDirectory, payloadName));
                expect.soft((await readdir(outputDirectory)).sort(), what).toEqual(payloadName === null ? [fileName] : [fileName, payloadName]);
            }
        }
    });

    it.runIf(process.platform === "win32")("refuses a basename with a colon on Windows (an alternate data stream; spec \"Colon on Windows\")", async () => {
        for (const layout of ["inline", "offloaded", "flightboxFile"] as const) {
            await expectRejectedWith(
                encryptToFiles({ profile, input: [], outputDirectory: directory, basename: "x:stream", layout }),
                "INVALID_ARGUMENT",
                "basename",
            );
        }
        expect(await readdir(directory)).toEqual([]);
    });

    it.runIf(process.platform !== "win32")("uses a basename with a colon as given on POSIX systems (spec \"Colon on POSIX systems\")", async () => {
        const files = await encryptToFiles({ profile, input: [generatedPayload(100)], outputDirectory: directory, basename: "rec_20:43" });
        expect(files.cryptainerPath).toBe(join(directory, "rec_20:43.crypt.json"));
        expect(await readdir(directory)).toEqual(["rec_20:43.crypt.json"]);
    });
});

describe("flightbox files of the file helper", () => {
    it("writes <basename>.flightbox~, its head committed before the first chunk is read, then renames it (spec \"Flightbox file created\")", async () => {
        const payload = generatedPayload(300_007);
        const flightboxPath = join(directory, "Clip.flightbox");
        const temporaryPath = flightboxPath + "~";
        const observed: { names: string[]; temporaryBytes: Uint8Array }[] = [];
        async function* chunks(): AsyncGenerator<Uint8Array> {
            for (let offset = 0; offset < payload.length; offset += 65536) {
                observed.push({
                    names: (await readdir(directory)).sort(),
                    temporaryBytes: new Uint8Array(await readFile(temporaryPath)),
                });
                yield payload.subarray(offset, offset + 65536);
            }
        }
        const files = await encryptToFiles({
            profile, input: chunks(), outputDirectory: directory, basename: "Clip.CRYPT", layout: "flightboxFile",
        });
        expect(files.cryptainerPath).toBe(flightboxPath);
        expect(files.payloadPath).toBeNull();
        expect(await readdir(directory)).toEqual(["Clip.flightbox"]);
        expect(observed.every(({ names }) => names.length === 1 && names[0] === "Clip.flightbox~")).toBe(true);
        const file = new Uint8Array(await readFile(flightboxPath));
        // When the first chunk is read, the file holds the label and the head, and nothing more
        const head = observed[0]!.temporaryBytes;
        expectSameBytes(head.subarray(0, FLIGHTBOX_FILE_LABEL.length), FLIGHTBOX_FILE_LABEL, "label");
        expect(head.length).toBeGreaterThan(FLIGHTBOX_FILE_LABEL.length);
        expectSameBytes(file.subarray(0, head.length), head, "head");
        expect(observed[1]!.temporaryBytes.length).toBeGreaterThan(head.length + 65536);
        // Then each chunk, and the remaining file bytes, ending with the tail
        const { remainingFileBytes, document } = files.finished;
        expectSameBytes(file.subarray(file.length - remainingFileBytes!.length), remainingFileBytes!, "remaining file bytes");
        expectSameBytes(file.subarray(file.length - document.length), document, "tail");
        expect(files.finished.cryptainerSuffix).toBe(".flightbox");
    });

    it("reads a payload file into a flightbox file", async () => {
        const inputPath = join(directory, "payload.bin");
        await writeFile(inputPath, generatedPayload(100_001));
        const files = await encryptToFiles({
            profile, inputPath, outputDirectory: directory, basename: "recording.bin.flightbox", layout: "flightboxFile",
            options: { documentFormat: "cbor" }, readChunkSize: 4096,
        });
        expect(files.cryptainerPath).toBe(join(directory, "recording.bin.flightbox"));
        expect((await readdir(directory)).sort()).toEqual(["payload.bin", "recording.bin.flightbox"]);
    });

    it("refuses an existing final or temporary file before encrypting, leaving it unchanged (spec \"Leftover recording\")", async () => {
        for (const existingName of ["clip.flightbox", "clip.flightbox~"]) {
            const existingPath = join(directory, existingName);
            await writeFile(existingPath, "existing");
            let pulled = false;
            async function* chunks(): AsyncGenerator<Uint8Array> {
                pulled = true;
                yield generatedPayload(10);
            }
            const error = await expectRejectedWith(
                encryptToFiles({ profile, input: chunks(), outputDirectory: directory, basename: "clip", layout: "flightboxFile" }),
                "SINK_WRITE_FAILURE",
            );
            expect((error.cause as { code: string }).code).toBe("EEXIST");
            expect(pulled).toBe(false);
            expect(await readdir(directory)).toEqual([existingName]);
            expect(await readFile(existingPath, "utf8")).toBe("existing");
            await rm(existingPath);
        }
    });

    it("refuses a final file created during the recording, deleting its own (spec \"File appearing during the recording\")", async () => {
        const flightboxPath = join(directory, "clip.flightbox");
        async function* chunks(): AsyncGenerator<Uint8Array> {
            yield generatedPayload(100_000);
            await writeFile(flightboxPath, "another program");
            yield generatedPayload(100_000);
        }
        const error = await expectRejectedWith(
            encryptToFiles({ profile, input: chunks(), outputDirectory: directory, basename: "clip", layout: "flightboxFile" }),
            "SINK_WRITE_FAILURE",
        );
        expect((error.cause as { code: string }).code).toBe("EEXIST");
        expect(await readdir(directory)).toEqual(["clip.flightbox"]);
        expect(await readFile(flightboxPath, "utf8")).toBe("another program");
    });

    it("leaves neither the flightbox file nor its temporary file when reading fails midway (spec \"Source failing midway\")", async () => {
        let isTemporaryFileSeen = false;
        async function* failing(): AsyncGenerator<Uint8Array> {
            yield generatedPayload(100_000);
            isTemporaryFileSeen = existsSync(join(directory, "Clip.flightbox~"));
            yield generatedPayload(100_000);
            throw new Error("the source broke");
        }
        const error = await expectRejectedWith(
            encryptToFiles({ profile, input: failing(), outputDirectory: directory, basename: "Clip.CRYPT", layout: "flightboxFile" }),
            "INVALID_ARGUMENT",
            "input",
        );
        expect((error.cause as Error).message).toBe("the source broke");
        expect(isTemporaryFileSeen).toBe(true);
        expect(await readdir(directory)).toEqual([]);
    });

    it("leaves no file when a chunk is refused, and closes the source", async () => {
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
            encryptToFiles({ profile, input: chunks(), outputDirectory: directory, basename: "refused", layout: "flightboxFile" }),
            "INVALID_ARGUMENT",
        );
        expect(closed).toBe(true);
        expect(await readdir(directory)).toEqual([]);
    });

    it("creates no file when the creation fails its checks (Extended JSON, a closed profile)", async () => {
        let pulled = false;
        async function* chunks(): AsyncGenerator<Uint8Array> {
            pulled = true;
            yield generatedPayload(10);
        }
        await expectRejectedWith(
            encryptToFiles({
                profile, input: chunks(), outputDirectory: directory, basename: "json", layout: "flightboxFile",
                options: { documentFormat: "json" },
            }),
            "INVALID_ARGUMENT",
            "options.documentFormat",
        );
        const closedProfile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        closedProfile.close();
        await expectRejectedWith(
            encryptToFiles({ profile: closedProfile, input: chunks(), outputDirectory: directory, basename: "closed", layout: "flightboxFile" }),
            "WRONG_STATE",
        );
        expect(pulled).toBe(false);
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
