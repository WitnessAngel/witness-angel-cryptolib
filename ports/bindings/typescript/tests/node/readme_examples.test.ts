// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The code samples of README.md (task 11.1), run here. Each region between "// example:begin NAME" and
// "// example:end" is the body of the README block preceded by "<!-- example: NAME -->", whose import lines name the
// package instead of the test build; the last test checks that both texts are the same. The browser and Worker
// samples of the README are copied from tests/browser_pages/vite_sample/main.js and tests/browser/flightbox_worker.ts.

import { mkdtemp, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    CryptainerMetadata,
    DeviceProfile,
    FlightboxError,
    FlightboxUuid,
    OFFLOADED_PAYLOAD_SUFFIX,
    TEMPORARY_FILE_SUFFIX,
    flightboxFileName,
    initFlightbox,
    type MetadataValue,
} from "#flightbox-test-build";
import { createEncryptionStream } from "#flightbox-test-build/web-streams";
import { encryptToFiles } from "#flightbox-test-build/node";
import { decodeBase64, generatedPayload, goldenProfile, splitPayload, SINGLE_LAYER_PROFILE, TEST_PROFILES } from "../shared/helpers.ts";

const README_PATH = fileURLToPath(new URL("../../README.md", import.meta.url));
const THIS_PATH = fileURLToPath(import.meta.url);

let directory: string;
let profilePath: string;
let inputPath: string;

beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), "wa-flightbox-readme-"));
    profilePath = join(directory, "device_profile.cbor");
    await writeFile(profilePath, goldenProfile(SINGLE_LAYER_PROFILE));
    inputPath = join(directory, "recording.bin");
    await writeFile(inputPath, generatedPayload(300_000));
});
afterAll(async () => {
    await rm(directory, { recursive: true, force: true });
});

describe("the README samples", () => {
    it("chunked", async () => {
        const chunks = splitPayload(generatedPayload(100_000), 30_000);
        // example:begin chunked
        await initFlightbox();
        const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
        const encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, { documentFormat: "cbor" });
        profile.close(); // the encryptor keeps what it needs

        const payloadCiphertext: Uint8Array[] = [];
        for (const chunk of chunks) {
            payloadCiphertext.push(encryptor.encryptChunk(chunk)); // may be empty, never held back beyond a block
        }
        const finished = encryptor.finalizeCryptainer();
        encryptor.close();
        payloadCiphertext.push(finished.remainingPayloadCiphertext);

        const cryptainerName = "recording" + finished.cryptainerSuffix; // "recording.crypt.cbor"
        const payloadName = cryptainerName + OFFLOADED_PAYLOAD_SUFFIX; // "recording.crypt.cbor.payload"
        // example:end
        expect(cryptainerName).toBe("recording.crypt.cbor");
        expect(payloadName).toBe("recording.crypt.cbor.payload");
        expect(payloadCiphertext.reduce((total, part) => total + part.length, 0)).toBeGreaterThan(100_000);
        expect(finished.document.length).toBeGreaterThan(0);
    });

    it("flightbox", async () => {
        const chunks = splitPayload(generatedPayload(100_000), 30_000);
        const outputDirectory = await mkdtemp(join(directory, "flightbox-"));
        // example:begin flightbox
        await initFlightbox();
        const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
        const encryptor = CryptainerEncryptor.createFlightboxFile(profile); // WA-CBOR documents
        profile.close();

        const flightboxPath = join(outputDirectory, flightboxFileName("recording")); // ".../recording.flightbox"
        const file = await open(flightboxPath + TEMPORARY_FILE_SUFFIX, "wx");
        try {
            await file.write(encryptor.flightboxFileHead!);
            await file.sync(); // first commit: the wrapped keys are on the storage device
            for (const chunk of chunks) {
                await file.write(encryptor.encryptChunk(chunk)); // one chunk item, or nothing
            }
            const finished = encryptor.finalizeCryptainer();
            await file.write(finished.remainingFileBytes!); // the last chunk item and the tail
            await file.sync(); // second commit: the file is finished
        } finally {
            encryptor.close();
            await file.close();
        }
        await rename(flightboxPath + TEMPORARY_FILE_SUFFIX, flightboxPath); // replaces an existing file, unlike encryptToFiles
        // example:end
        expect(flightboxPath).toBe(join(outputDirectory, "recording.flightbox"));
        expect((await readFile(flightboxPath)).length).toBeGreaterThan(100_000);
    });

    it("files", async () => {
        const outputDirectory = directory;
        // example:begin files
        await initFlightbox();
        const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
        try {
            const files = await encryptToFiles({
                profile,
                inputPath,
                outputDirectory,
                basename: "recording.bin",
                layout: "offloaded",
                options: { documentFormat: "cbor" },
            });
            console.log(files.cryptainerPath, files.payloadPath); // .../recording.bin.crypt.cbor and its .payload
        } finally {
            profile.close();
        }
        // example:end
        await readFile(join(directory, "recording.bin.crypt.cbor"));
        await readFile(join(directory, "recording.bin.crypt.cbor.payload"));
    });

    it("streams", async () => {
        const source = new Blob([generatedPayload(200_000)]).stream();
        const received: Uint8Array[] = [];
        const destination = new WritableStream<Uint8Array>({ write: (chunk) => void received.push(chunk) });
        const profileBytes = goldenProfile(SINGLE_LAYER_PROFILE);
        // example:begin streams
        await initFlightbox();
        const profile = DeviceProfile.load(profileBytes);
        const { stream, result } = createEncryptionStream(
            CryptainerEncryptor.createOffloaded(profile),
        );
        profile.close();
        await source.pipeThrough(stream).pipeTo(destination); // payload ciphertext chunks to the destination
        const { document, cryptainerSuffix } = await result; // the adapter has closed the encryptor
        // example:end
        expect(cryptainerSuffix).toBe(".crypt.json");
        expect(document.length).toBeGreaterThan(0);
        expect(received.reduce((total, part) => total + part.length, 0)).toBeGreaterThan(200_000);
    });

    it("metadata", async () => {
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        // example:begin metadata
        const metadata = new Map<string, MetadataValue>([
            ["device_uid", FlightboxUuid.fromString("0f6e3d1a-8b2c-4d5e-9f70-112233445566")],
            ["recorded_at", "2026-11-22T10:00:00Z"], // no date type: text, or an integer
            ["sensors", [{ name: "front", frames: 25 }, { name: "rear", frames: 30 }]],
            ["serial", 2n ** 40n], // safe integers as number, the signed 64-bit range as bigint
            ["thumbnail", new Uint8Array([0x89, 0x50, 0x4e, 0x47])],
        ]);
        const encryptor = CryptainerEncryptor.createInline(profile, CryptainerMetadata.of(metadata));
        // example:end
        expect(encryptor.finalizeCryptainer().document.length).toBeGreaterThan(0);
        encryptor.close();
        profile.close();
    });

    it("errors", async () => {
        const profileBytes = decodeBase64(TEST_PROFILES["missing_second_key"]!.cbor_base64);
        let reported = "";
        // example:begin errors
        try {
            DeviceProfile.load(profileBytes).close(); // the whole profile is checked here, before any random draw
        } catch (error) {
            if (!(error instanceof FlightboxError)) {
                throw error;
            }
            switch (error.kind) {
                case "MISSING_PUBLIC_KEY":
                case "KEY_CONSTRAINT_VIOLATION":
                    // error.statusName is "WA_STATUS_MISSING_PUBLIC_KEY", as the C and Rust tools print it
                    reported = `${error.description} at ${error.location}`;
                    break;
                default:
                    throw error;
            }
        }
        // example:end
        expect(reported).toBe(
            "no public key entry matches a key cipher layer at cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]",
        );
    });

    it("are the samples of README.md", async () => {
        const readme = await readFile(README_PATH, "utf8");
        const source = await readFile(THIS_PATH, "utf8");
        const regions = new Map<string, string>();
        for (const match of source.matchAll(/^( *)\/\/ example:begin (\w+)\n([\s\S]*?)^ *\/\/ example:end$/gm)) {
            const indent = match[1]!.length;
            regions.set(match[2]!, match[3]!.split("\n").map((line) => line.slice(indent)).join("\n").trimEnd());
        }
        expect([...regions.keys()]).toEqual(["chunked", "flightbox", "files", "streams", "metadata", "errors"]);
        for (const [name, region] of regions) {
            const block = new RegExp(`<!-- example: ${name} -->\\n\`\`\`ts\\n([\\s\\S]*?)\\n\`\`\``).exec(readme);
            expect(block, `README block ${name}`).not.toBeNull();
            const body = block![1]!.split("\n").filter((line) => !line.startsWith("import ")).join("\n").trim();
            expect(body, `README block ${name}`).toBe(region.trim());
        }
    });
});
