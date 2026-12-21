// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Web Streams adapter (spec "Web Streams adapter"), in every runtime and engine; the decryption by wacryptolib
// of a piped cryptainer is in tests/node/binding_outputs.test.ts.

import { beforeAll, describe, expect, it } from "vitest";
import { CryptainerEncryptor, DeviceProfile, FlightboxError, initFlightbox } from "#flightbox-test-build";
import { createEncryptionStream } from "#flightbox-test-build/web-streams";
import { createDeterministicEncryptor, createDeterministicFlightboxFileEncryptor } from "#flightbox-test-build/testing";
import {
    ALL_PAYLOAD_ALGOS_PROFILE,
    FLIGHTBOX_FILE_LABEL,
    concatenate,
    expectFlightboxError,
    expectRejectedWith,
    expectSameBytes,
    generatedPayload,
    goldenProfile,
    runEncryptor,
    runFlightboxFileEncryptor,
    splitPayload,
} from "./helpers.ts";

const SEED = 99n;
const OPTIONS = { documentFormat: "cbor" } as const;

beforeAll(async () => {
    await initFlightbox();
});

/** A readable byte stream of `payload` in chunks of `chunkSize`. */
function payloadStream(payload: Uint8Array, chunkSize: number): ReadableStream<Uint8Array> {
    let offset = 0;
    return new ReadableStream<Uint8Array>({
        pull(controller) {
            if (offset >= payload.length) {
                controller.close();
                return;
            }
            controller.enqueue(payload.slice(offset, offset + chunkSize));
            offset += chunkSize;
        },
    });
}

function collector(): { writable: WritableStream<Uint8Array>; chunks: Uint8Array[] } {
    const chunks: Uint8Array[] = [];
    return { writable: new WritableStream({ write: (chunk) => void chunks.push(chunk) }), chunks };
}

describe("the Web Streams adapter", () => {
    it("pipes 10 MiB through an offloaded encryptor (spec \"Piping a file through the stream\")", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload(10 << 20);
        const { stream, result } = createEncryptionStream(createDeterministicEncryptor(profile, "offloaded", undefined, OPTIONS, SEED));
        const { writable, chunks } = collector();
        await payloadStream(payload, 65536 + 3).pipeThrough(stream).pipeTo(writable);
        const finished = await result;
        const reference = runEncryptor(createDeterministicEncryptor(profile, "offloaded", undefined, OPTIONS, SEED), splitPayload(payload, 1 << 20));
        expectSameBytes(finished.document, reference.finished.document, "cryptainer");
        // The collected chunks hold the remaining payload ciphertext too: the readable side ends with it
        expectSameBytes(concatenate(chunks), reference.payloadCiphertext, "payload ciphertext");
        expect(chunks.every((chunk) => chunk.length > 0)).toBe(true);
        profile.close();
    });

    it("gives the bytes of a flightbox file in order, the head first (spec \"Web Streams adapter for flightbox files\")", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const payload = generatedPayload(1 << 20);
        const encryptor = createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED);
        const head = encryptor.flightboxFileHead!;
        const { stream, result } = createEncryptionStream(encryptor);
        const { writable, chunks } = collector();
        await payloadStream(payload, 65536 + 3).pipeThrough(stream).pipeTo(writable);
        const finished = await result;
        // The same chunk calls give the same file: one chunk item per call
        const reference = runFlightboxFileEncryptor(
            createDeterministicFlightboxFileEncryptor(profile, undefined, undefined, SEED),
            splitPayload(payload, 65536 + 3),
        );
        expectSameBytes(chunks[0]!, head, "first chunk of the stream");
        expectSameBytes(head.subarray(0, FLIGHTBOX_FILE_LABEL.length), FLIGHTBOX_FILE_LABEL, "label");
        expectSameBytes(concatenate(chunks), reference.file, "flightbox file");
        expectSameBytes(finished.document, reference.finished.document, "tail");
        expectSameBytes(finished.remainingFileBytes!, chunks[chunks.length - 1]!, "last chunk of the stream");
        expect(chunks.every((chunk) => chunk.length > 0)).toBe(true);
        expectFlightboxError(() => encryptor.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        profile.close();
    });

    it("rejects and closes the encryptor when the writable side is aborted (spec \"Aborted stream\")", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, OPTIONS);
        const { stream, result } = createEncryptionStream(encryptor);
        const reading = stream.readable.pipeTo(new WritableStream()).catch((error: unknown) => error);
        const writer = stream.writable.getWriter();
        await writer.write(generatedPayload(100_000));
        await writer.abort(new Error("stopped by the caller"));
        const error = await expectRejectedWith(result, "WRONG_STATE");
        expect((error.cause as Error).message).toBe("stopped by the caller");
        expect(await reading).toBeInstanceOf(FlightboxError);
        expectFlightboxError(() => encryptor.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        expectFlightboxError(() => encryptor.finalizeCryptainer(), "WRONG_STATE");
        profile.close();
    });

    it("rejects and closes the encryptor when the readable side is cancelled", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, OPTIONS);
        const { stream, result } = createEncryptionStream(encryptor);
        const writer = stream.writable.getWriter();
        void writer.write(generatedPayload(100_000)).catch(() => undefined);
        await stream.readable.cancel("not needed");
        await expectRejectedWith(result, "WRONG_STATE");
        await expectRejectedWith(writer.closed, "WRONG_STATE");
        expectFlightboxError(() => encryptor.finalizeCryptainer(), "WRONG_STATE");
        profile.close();
    });

    it("errors both sides with the encryptor's error", async () => {
        const profile = DeviceProfile.load(goldenProfile(ALL_PAYLOAD_ALGOS_PROFILE));
        const encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, OPTIONS);
        const { stream, result } = createEncryptionStream(encryptor);
        const reading = stream.readable.pipeTo(new WritableStream()).catch((error: unknown) => error);
        const writer = stream.writable.getWriter();
        await expectRejectedWith(writer.write("not bytes" as never), "INVALID_ARGUMENT");
        await expectRejectedWith(result, "INVALID_ARGUMENT");
        expect((await reading as FlightboxError).kind).toBe("INVALID_ARGUMENT");
        expectFlightboxError(() => encryptor.finalizeCryptainer(), "WRONG_STATE");
        profile.close();
    });

    it("refuses what is not an encryptor", () => {
        expectFlightboxError(() => createEncryptionStream({} as never), "INVALID_ARGUMENT", "encryptor");
    });
});
