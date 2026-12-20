// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The Web Streams adapter (entry point `./web-streams`, design D6): an offloaded encryptor as a pair of streams,
 * payload chunks in, payload ciphertext chunks out, usable with `pipeThrough`.
 *
 * The pair is built from a `WritableStream` and a `ReadableStream` rather than a `TransformStream`, whose
 * `cancel` callback, needed to close the encryptor when the writable side is aborted, is missing from older
 * runtimes (design.md, "Implementation findings").
 *
 * @module
 */

import { CryptainerEncryptor, type FinishedCryptainer } from "./api.js";
import { FlightboxError } from "./errors.js";

/** The streams of an encryption, and the promise of its finalization. */
export interface EncryptionStream {
    /** Payload chunks in (`writable`), payload ciphertext chunks out (`readable`). */
    stream: ReadableWritablePair<Uint8Array, Uint8Array>;
    /**
     * Fulfilled with the finalization result once the writable side is closed and the last ciphertext enqueued;
     * rejected, the encryptor being closed, when either side errors, is aborted or is cancelled.
     */
    result: Promise<FinishedCryptainer>;
}

function abandonment(reason: unknown, detail: string): FlightboxError {
    if (reason instanceof FlightboxError) {
        return reason;
    }
    return new FlightboxError("WRONG_STATE", { detail, cause: reason });
}

/**
 * The streams of `encryptor`, which should be offloaded, from {@link CryptainerEncryptor.createOffloaded} (an inline
 * one gives no ciphertext chunk, its whole payload ciphertext being in the cryptainer). The adapter owns the encryptor: it closes it at the end, on success
 * as on failure.
 */
export function createEncryptionStream(encryptor: CryptainerEncryptor): EncryptionStream {
    if (!(encryptor instanceof CryptainerEncryptor)) {
        throw new FlightboxError("INVALID_ARGUMENT", { location: "encryptor", detail: "a CryptainerEncryptor is expected" });
    }
    let resolveResult!: (finished: FinishedCryptainer) => void;
    let rejectResult!: (error: unknown) => void;
    const result = new Promise<FinishedCryptainer>((resolve, reject) => {
        resolveResult = resolve;
        rejectResult = reject;
    });
    // The rejection is also delivered through the streams: an unobserved promise must not end a Node.js process
    result.catch(() => undefined);

    let readableController!: ReadableStreamDefaultController<Uint8Array>;
    let writableController!: WritableStreamDefaultController;
    let settled = false;
    let resumeWriter: (() => void) | undefined;

    const resume = (): void => {
        const resumeNow = resumeWriter;
        resumeWriter = undefined;
        resumeNow?.();
    };
    const fail = (error: FlightboxError, from: "readable" | "writable" | "encryptor"): void => {
        if (settled) {
            return;
        }
        settled = true;
        encryptor.close();
        rejectResult(error);
        if (from !== "readable") {
            readableController.error(error);
        }
        if (from !== "writable") {
            writableController.error(error);
        }
        resume();
    };

    const readable = new ReadableStream<Uint8Array>(
        {
            start(controller) {
                readableController = controller;
            },
            pull() {
                resume();
            },
            cancel(reason) {
                fail(abandonment(reason, "the readable side of the encryption stream was cancelled"), "readable");
            },
        },
        { highWaterMark: 1 },
    );

    const writable = new WritableStream<Uint8Array>(
        {
            start(controller) {
                writableController = controller;
            },
            async write(chunk) {
                if (settled) {
                    throw new FlightboxError("WRONG_STATE", { detail: "the encryption stream has ended" });
                }
                let output: Uint8Array;
                try {
                    output = encryptor.encryptChunk(chunk);
                } catch (error) {
                    const converted = abandonment(error, "the encryptor failed");
                    fail(converted, "encryptor");
                    throw converted;
                }
                if (output.length > 0) {
                    readableController.enqueue(output);
                }
                const desiredSize = readableController.desiredSize;
                if (desiredSize !== null && desiredSize <= 0 && !settled) {
                    await new Promise<void>((resolve) => {
                        resumeWriter = resolve;
                    });
                }
            },
            close() {
                if (settled) {
                    throw new FlightboxError("WRONG_STATE", { detail: "the encryption stream has ended" });
                }
                let finished: FinishedCryptainer;
                try {
                    finished = encryptor.finalizeCryptainer();
                } catch (error) {
                    const converted = abandonment(error, "the encryptor failed");
                    fail(converted, "encryptor");
                    throw converted;
                }
                settled = true;
                encryptor.close();
                if (finished.remainingPayloadCiphertext.length > 0) {
                    readableController.enqueue(finished.remainingPayloadCiphertext);
                }
                readableController.close();
                resolveResult(finished);
            },
            abort(reason) {
                fail(abandonment(reason, "the writable side of the encryption stream was aborted"), "writable");
            },
        },
        { highWaterMark: 1 },
    );

    return { stream: { readable, writable }, result };
}
