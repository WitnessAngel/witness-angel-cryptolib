// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Cryptainers made with platform randomness, written with a manifest.json into $WA_BINDING_OUTPUTS_DIR for
// ports/bindings/tests/test_binding_outputs_decryption.py (specs "Decryption of TypeScript outputs", "Offloaded
// encryption under Node.js", "Metadata tree in the cryptainer", "Piping a file through the stream", "Files written
// in order", "File assembled by the caller", "Stream piped to a file", "Flightbox file created"). A flightbox file
// has no payload file. Without the variable, the outputs go to a temporary directory, deleted afterwards.

import { createHash } from "node:crypto";
import { mkdir, mkdtemp, open, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    CryptainerMetadata,
    DeviceProfile,
    encryptPayloadInOneCall,
    initFlightbox,
    type CryptainerLayout,
    type EncryptorOptions,
} from "#flightbox-test-build";
import { encryptToFiles, flightboxFileName } from "#flightbox-test-build/node";
import { createEncryptionStream } from "#flightbox-test-build/web-streams";
import {
    ALL_PAYLOAD_ALGOS_PROFILE,
    GOLDEN_CASES,
    METADATA_TREES,
    SINGLE_LAYER_PROFILE,
    concatenate,
    generatedPayload,
    goldenProfile,
    runEncryptor,
    runFlightboxFileEncryptor,
    splitPayload,
} from "../shared/helpers.ts";

interface ManifestEntry {
    name: string;
    profile_name: string;
    cryptainer: string;
    payload_file: string | null;
    metadata_name: string | null;
    payload_sha256: string;
}

const outputsFromEnvironment = process.env["WA_BINDING_OUTPUTS_DIR"]?.trim();
let outputsDir: string;
const entries: ManifestEntry[] = [];
const PROFILE_NAMES = [...new Set(GOLDEN_CASES.map((goldenCase) => goldenCase.name.split("/")[0]!))];

function sha256(bytes: Uint8Array): string {
    return createHash("sha256").update(bytes).digest("hex");
}

async function record(
    name: string,
    profileName: string,
    cryptainerFile: string,
    payloadFile: string | null,
    metadataName: string | null,
    payload: Uint8Array,
): Promise<void> {
    expect(entries.some((entry) => entry.name === name)).toBe(false);
    entries.push({
        name,
        profile_name: profileName,
        cryptainer: cryptainerFile,
        payload_file: payloadFile,
        metadata_name: metadataName,
        payload_sha256: sha256(payload),
    });
}

async function writeEncryptorOutputs(
    name: string,
    profileName: string,
    layout: CryptainerLayout,
    options: EncryptorOptions,
    metadataName: string | null,
    payload: Uint8Array,
    chunkSize: number,
): Promise<void> {
    const profile = DeviceProfile.load(goldenProfile(profileName));
    const metadata = metadataName === null ? undefined : CryptainerMetadata.of(METADATA_TREES[metadataName]!());
    if (layout === "flightboxFile") {
        // The caller writes the head, the output of each chunk call, then the remaining file bytes, into one file
        const { file, finished } = runFlightboxFileEncryptor(
            CryptainerEncryptor.createFlightboxFile(profile, metadata, options), splitPayload(payload, chunkSize),
        );
        profile.close();
        const flightboxFile = flightboxFileName(name);
        expect(finished.cryptainerSuffix).toBe(".flightbox");
        await writeFile(join(outputsDir, flightboxFile), file);
        await record(name, profileName, flightboxFile, null, metadataName, payload);
        return;
    }
    const offloaded = layout === "offloaded";
    const encryptor = offloaded
        ? CryptainerEncryptor.createOffloaded(profile, metadata, options)
        : CryptainerEncryptor.createInline(profile, metadata, options);
    const result = runEncryptor(encryptor, splitPayload(payload, chunkSize));
    profile.close();
    const cryptainerFile = `${name}${result.finished.cryptainerSuffix}`;
    await writeFile(join(outputsDir, cryptainerFile), result.finished.document);
    let payloadFile: string | null = null;
    if (offloaded) {
        payloadFile = `${cryptainerFile}.payload`;
        await writeFile(join(outputsDir, payloadFile), result.payloadCiphertext);
    } else {
        expect(result.payloadCiphertext.length).toBe(0);
    }
    await record(name, profileName, cryptainerFile, payloadFile, metadataName, payload);
}

beforeAll(async () => {
    await initFlightbox();
    if (outputsFromEnvironment) {
        // The directory is this test's: the outputs of an earlier run (it holds a manifest) are replaced
        outputsDir = outputsFromEnvironment;
        const existing = await readdir(outputsDir).catch(() => [] as string[]);
        if (existing.length > 0 && !existing.includes("manifest.json")) {
            throw new Error(`${outputsDir} holds files but no manifest.json: not deleted, give an empty directory`);
        }
        await rm(outputsDir, { recursive: true, force: true });
        await mkdir(outputsDir, { recursive: true });
    } else {
        outputsDir = await mkdtemp(join(tmpdir(), "wa-flightbox-outputs-"));
    }
});

afterAll(async () => {
    await writeFile(join(outputsDir, "manifest.json"), JSON.stringify({ outputs: entries }, null, 1) + "\n");
    if (!outputsFromEnvironment) {
        await rm(outputsDir, { recursive: true, force: true });
    }
});

describe("outputs for the decryption by wacryptolib", () => {
    it("cover every golden profile, in each format, inline and offloaded, with tree metadata", async () => {
        expect(PROFILE_NAMES.length).toBe(6);
        const payload = generatedPayload(70_001);
        for (const profileName of PROFILE_NAMES) {
            for (const documentFormat of ["json", "cbor"] as const) {
                for (const ciphertextLocation of ["inline", "offloaded"] as const) {
                    const metadataName = ciphertextLocation === "inline" ? "ascii" : "non_ascii";
                    await writeEncryptorOutputs(
                        `chunks_${profileName}_${documentFormat}_${ciphertextLocation}`,
                        profileName,
                        ciphertextLocation,
                        { documentFormat },
                        metadataName,
                        payload,
                        4099,
                    );
                }
            }
        }
    });

    it("include 1 MiB offloaded in 4096-byte chunks, in each format (spec \"Offloaded encryption under Node.js\")", async () => {
        for (const documentFormat of ["json", "cbor"] as const) {
            await writeEncryptorOutputs(
                `one_mebibyte_${documentFormat}`,
                SINGLE_LAYER_PROFILE,
                "offloaded",
                { documentFormat },
                null,
                generatedPayload(1 << 20),
                4096,
            );
        }
    });

    it("include an empty payload", async () => {
        await writeEncryptorOutputs("empty_payload", ALL_PAYLOAD_ALGOS_PROFILE, "offloaded", {}, null, new Uint8Array(0), 0);
    });

    it("include flightbox files assembled by the caller, for every golden profile (spec \"File assembled by the caller\")", async () => {
        const payload = generatedPayload(70_001);
        for (const profileName of PROFILE_NAMES) {
            await writeEncryptorOutputs(
                `flightbox_${profileName}`, profileName, "flightboxFile", {}, "ascii", payload, 4099,
            );
        }
        await writeEncryptorOutputs(
            "flightbox_empty_payload", ALL_PAYLOAD_ALGOS_PROFILE, "flightboxFile", { documentFormat: "cbor" }, null,
            new Uint8Array(0), 0,
        );
    });

    it("include a one-call cryptainer", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload(33_333);
        const cryptainer = encryptPayloadInOneCall(
            profile, payload, CryptainerMetadata.of(METADATA_TREES["ascii"]!()), { documentFormat: "cbor" },
        );
        profile.close();
        await writeFile(join(outputsDir, "one_call.crypt.cbor"), cryptainer);
        await record("one_call", ALL_PAYLOAD_ALGOS_PROFILE, "one_call.crypt.cbor", null, "ascii", payload);
    });

    it("include 10 MiB piped through the Web Streams adapter", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload(10 << 20);
        const { stream, result } = createEncryptionStream(
            CryptainerEncryptor.createOffloaded(profile, undefined, { documentFormat: "json" }),
        );
        profile.close();
        const collected: Uint8Array[] = [];
        let offset = 0;
        await new ReadableStream<Uint8Array>({
            pull(controller) {
                if (offset >= payload.length) return controller.close();
                controller.enqueue(payload.slice(offset, offset + 100_000));
                offset += 100_000;
            },
        })
            .pipeThrough(stream)
            .pipeTo(new WritableStream({ write: (chunk) => void collected.push(chunk) }));
        const finished = await result;
        await writeFile(join(outputsDir, "web_stream.crypt.json"), finished.document);
        await writeFile(join(outputsDir, "web_stream.crypt.json.payload"), concatenate(collected));
        await record("web_stream", ALL_PAYLOAD_ALGOS_PROFILE, "web_stream.crypt.json", "web_stream.crypt.json.payload", null, payload);
    });

    it("include a flightbox file piped through the Web Streams adapter into a file (spec \"Stream piped to a file\")", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload((3 << 20) + 5);
        const { stream, result } = createEncryptionStream(
            CryptainerEncryptor.createFlightboxFile(profile, CryptainerMetadata.of(METADATA_TREES["non_ascii"]!())),
        );
        profile.close();
        const handle = await open(join(outputsDir, "web_stream_flightbox.flightbox"), "wx");
        let offset = 0;
        try {
            await new ReadableStream<Uint8Array>({
                pull(controller) {
                    if (offset >= payload.length) return controller.close();
                    controller.enqueue(payload.slice(offset, offset + 100_000));
                    offset += 100_000;
                },
            })
                .pipeThrough(stream)
                .pipeTo(new WritableStream({
                    write: async (chunk) => {
                        await handle.write(chunk);
                    },
                    // The adapter commits nothing: the consumer syncs the file at the end of the stream
                    close: async () => {
                        await handle.sync();
                    },
                }));
        } finally {
            await handle.close();
        }
        const finished = await result;
        expect(finished.cryptainerSuffix).toBe(".flightbox");
        await record(
            "web_stream_flightbox", ALL_PAYLOAD_ALGOS_PROFILE, "web_stream_flightbox.flightbox", null, "non_ascii", payload,
        );
    });

    it("include files of the file helper", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload(300_007);
        const inputDir = await mkdtemp(join(tmpdir(), "wa-flightbox-input-"));
        const inputPath = join(inputDir, "payload.bin");
        await writeFile(inputPath, payload);
        const offloaded = await encryptToFiles({
            profile, inputPath, outputDirectory: outputsDir, basename: "File_Helper.CRYPT",
            layout: "offloaded", options: { documentFormat: "cbor" }, readChunkSize: 65536,
        });
        expect(offloaded.cryptainerPath).toBe(join(outputsDir, "File_Helper.crypt.cbor"));
        await record("file_helper_offloaded", ALL_PAYLOAD_ALGOS_PROFILE, "File_Helper.crypt.cbor", "File_Helper.crypt.cbor.payload", null, payload);
        await encryptToFiles({
            profile, input: [payload.subarray(0, 7), payload.subarray(7)], outputDirectory: outputsDir,
            basename: "file_helper_inline", metadata: CryptainerMetadata.of(METADATA_TREES["ascii"]!()),
        });
        await record("file_helper_inline", ALL_PAYLOAD_ALGOS_PROFILE, "file_helper_inline.crypt.json", null, "ascii", payload);
        const flightbox = await encryptToFiles({
            profile, inputPath, outputDirectory: outputsDir, basename: "Clip.CRYPT", layout: "flightboxFile",
            metadata: CryptainerMetadata.of(METADATA_TREES["ascii"]!()), readChunkSize: 65536,
        });
        expect(flightbox.cryptainerPath).toBe(join(outputsDir, "Clip.flightbox"));
        expect(flightbox.payloadPath).toBeNull();
        await record("file_helper_flightbox", ALL_PAYLOAD_ALGOS_PROFILE, "Clip.flightbox", null, "ascii", payload);
        profile.close();
        await rm(inputDir, { recursive: true, force: true });
    });
});
