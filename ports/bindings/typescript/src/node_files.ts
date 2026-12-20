// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Cryptainer files for Node.js-compatible runtimes (entry point `./node`, design D6), following sections 7.3, 9 and
 * 11.1 (rule 14) of the encryptor specification as the Rust command-line tool does: suffix normalization, no
 * overwriting, the payload file flushed to storage before the cryptainer file is created, and the removal of the
 * files created when anything fails.
 *
 * @module
 */

import type { FileHandle } from "node:fs/promises";

import { CryptainerEncryptor, checkCreation, type DeviceProfile, type FinishedCryptainer } from "./api.js";
import { FlightboxError, invalidArgument } from "./errors.js";
import { cryptainerFileName, normalizeCryptainerBasename } from "./file_names.js";
import type { CryptainerMetadata } from "./metadata.js";
import type { EncryptorOptions } from "./options.js";
import { OFFLOADED_PAYLOAD_SUFFIX } from "./runtime.js";

export { cryptainerFileName, normalizeCryptainerBasename };

/** What {@link encryptToFiles} takes. */
export interface EncryptToFilesParameters {
    /** The device profile. */
    profile: DeviceProfile;
    /** The cryptainer metadata, none by default. */
    metadata?: CryptainerMetadata;
    /** The payload file to read; exclusive with `input`. */
    inputPath?: string;
    /** The payload as chunks; exclusive with `inputPath`. */
    input?: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
    /** The directory of the files to create, which must exist. */
    outputDirectory: string;
    /** The file name without suffix; a trailing `.crypt`, `.crypt.json` or `.crypt.cbor`, in any case, is dropped. */
    basename: string;
    /** True to write the payload ciphertext to a payload file of its own (`<cryptainer file>.payload`); false by default. */
    offloaded?: boolean;
    /** The encryptor options. */
    options?: EncryptorOptions;
    /** The size of the reads of `inputPath`, 1 MiB by default. */
    readChunkSize?: number;
}

/** The files written by {@link encryptToFiles}. */
export interface EncryptedFiles {
    /** The cryptainer file. */
    cryptainerPath: string;
    /** The payload file, `null` for an inline cryptainer. */
    payloadPath: string | null;
    /** The finalization result (its `remainingPayloadCiphertext` is already written to the payload file). */
    finished: FinishedCryptainer;
}

const DEFAULT_READ_CHUNK_SIZE = 1024 * 1024;

function sinkFailure(path: string, cause: unknown): FlightboxError {
    return new FlightboxError("SINK_WRITE_FAILURE", { detail: `cannot write ${path}`, cause });
}

async function* readFileChunks(handle: FileHandle, chunkSize: number): AsyncGenerator<Uint8Array> {
    for (;;) {
        const buffer = new Uint8Array(chunkSize);
        const { bytesRead } = await handle.read(buffer, 0, chunkSize, null);
        if (bytesRead === 0) {
            return;
        }
        yield buffer.subarray(0, bytesRead);
    }
}

async function writeAll(handle: FileHandle, bytes: Uint8Array): Promise<void> {
    let offset = 0;
    while (offset < bytes.length) {
        const { bytesWritten } = await handle.write(bytes, offset, bytes.length - offset, null);
        offset += bytesWritten;
    }
}

/**
 * Encrypt a payload file, or chunks, into a cryptainer file of `outputDirectory`, and its payload file when
 * offloaded. Existing files are never overwritten: an existing output is refused before anything is encrypted, with
 * the sink write failure whose `cause` has the code `EEXIST`, the file being left unchanged. Errors: the
 * invalid-argument error for the parameters and for a payload that cannot be read (the read error as `cause`), the
 * sink write failure for the files (the file system error as `cause`), and those of the encryptor.
 */
export async function encryptToFiles(parameters: EncryptToFilesParameters): Promise<EncryptedFiles> {
    // The parameters and the options are read once, before the first await: the file names, the payload file and
    // the encryptor all follow that reading, whatever the caller changes afterwards (review of 2026-11-23)
    const { profile, metadata, inputPath, input, outputDirectory, basename, offloaded } = parameters;
    if ((inputPath === undefined) === (input === undefined)) {
        throw invalidArgument("inputPath", "exactly one of inputPath and input is expected");
    }
    if (typeof outputDirectory !== "string" || outputDirectory === "") {
        throw invalidArgument("outputDirectory", "a directory path is expected");
    }
    if (typeof basename !== "string") {
        throw invalidArgument("basename", "a file name is expected");
    }
    const stem = normalizeCryptainerBasename(basename);
    if (stem === "" || stem === "." || stem === ".." || /[\\/]/.test(stem) || stem.includes("\0")) {
        throw invalidArgument("basename", "a file name without directory is expected");
    }
    const readChunkSize = parameters.readChunkSize ?? DEFAULT_READ_CHUNK_SIZE;
    if (!Number.isSafeInteger(readChunkSize) || readChunkSize < 1) {
        throw invalidArgument("readChunkSize", "a positive integer is expected");
    }
    if (offloaded !== undefined && typeof offloaded !== "boolean") {
        throw invalidArgument("offloaded", "a boolean is expected");
    }
    const creation = checkCreation(profile, metadata, parameters.options);
    const [fs, path] = await Promise.all([import("node:fs/promises"), import("node:path")]);
    if (path.sep === "\\" && stem.includes(":")) {
        // On Windows, `name:stream` would write an alternate data stream of a file `name`, not a file of its own
        throw invalidArgument("basename", "a file name without a colon is expected on Windows");
    }
    const cryptainerPath = path.join(outputDirectory, cryptainerFileName(stem, creation.options.documentFormat));
    const payloadPath = offloaded === true ? cryptainerPath + OFFLOADED_PAYLOAD_SUFFIX : null;

    for (const outputPath of payloadPath === null ? [cryptainerPath] : [payloadPath, cryptainerPath]) {
        const existing = await fs.lstat(outputPath).catch(() => undefined);
        if (existing !== undefined) {
            throw sinkFailure(outputPath, Object.assign(new Error(`${outputPath} already exists`), { code: "EEXIST" }));
        }
    }

    const created: string[] = [];
    const handles: FileHandle[] = [];
    let encryptor: CryptainerEncryptor | undefined;
    let iterator: AsyncIterator<Uint8Array> | Iterator<Uint8Array> | undefined;
    let iteratorDone = false;
    const openNew = async (outputPath: string): Promise<FileHandle> => {
        let handle: FileHandle;
        try {
            handle = await fs.open(outputPath, "wx");
        } catch (error) {
            throw sinkFailure(outputPath, error);
        }
        created.push(outputPath);
        handles.push(handle);
        return handle;
    };
    const writeTo = async (handle: FileHandle, outputPath: string, bytes: Uint8Array): Promise<void> => {
        try {
            await writeAll(handle, bytes);
        } catch (error) {
            throw sinkFailure(outputPath, error);
        }
    };
    const syncAndClose = async (handle: FileHandle, outputPath: string): Promise<void> => {
        try {
            await handle.sync();
            handles.splice(handles.indexOf(handle), 1);
            await handle.close();
        } catch (error) {
            throw sinkFailure(outputPath, error);
        }
    };

    try {
        let source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
        let inputLocation: string;
        if (inputPath !== undefined) {
            inputLocation = "inputPath";
            let inputHandle: FileHandle;
            try {
                inputHandle = await fs.open(inputPath, "r");
            } catch (error) {
                throw new FlightboxError("INVALID_ARGUMENT", { location: "inputPath", detail: "cannot open", cause: error });
            }
            handles.push(inputHandle);
            source = readFileChunks(inputHandle, readChunkSize);
        } else {
            inputLocation = "input";
            source = input as AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
        }

        encryptor = CryptainerEncryptor.createChecked(creation, offloaded === true);
        const payloadHandle = payloadPath === null ? undefined : await openNew(payloadPath);
        iterator = Symbol.asyncIterator in source
            ? (source as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]()
            : (source as Iterable<Uint8Array>)[Symbol.iterator]();
        for (;;) {
            let next: IteratorResult<Uint8Array>;
            try {
                next = await iterator.next();
            } catch (error) {
                // A source that threw is finished: it is not closed as well
                iteratorDone = true;
                throw new FlightboxError("INVALID_ARGUMENT", {
                    location: inputLocation, detail: "reading the payload failed", cause: error,
                });
            }
            if (next.done === true) {
                iteratorDone = true;
                break;
            }
            const output = encryptor.encryptChunk(next.value);
            if (payloadHandle !== undefined && payloadPath !== null && output.length > 0) {
                await writeTo(payloadHandle, payloadPath, output);
            }
        }
        const finished = encryptor.finalizeCryptainer();
        encryptor.close();
        encryptor = undefined;
        if (payloadHandle !== undefined && payloadPath !== null) {
            await writeTo(payloadHandle, payloadPath, finished.remainingPayloadCiphertext);
            await syncAndClose(payloadHandle, payloadPath);
        }
        const cryptainerHandle = await openNew(cryptainerPath);
        await writeTo(cryptainerHandle, cryptainerPath, finished.document);
        await syncAndClose(cryptainerHandle, cryptainerPath);
        for (const handle of handles.splice(0)) {
            await handle.close().catch(() => undefined);
        }
        return { cryptainerPath, payloadPath, finished };
    } catch (error) {
        encryptor?.close();
        if (iterator !== undefined && !iteratorDone) {
            // As a for-await loop left early does: the source releases what it holds (its file, its stream)
            try {
                await iterator.return?.();
            } catch {
                // The error that stopped the encryption is the one reported
            }
        }
        for (const handle of handles.splice(0)) {
            await handle.close().catch(() => undefined);
        }
        for (const createdPath of created) {
            await fs.unlink(createdPath).catch(() => undefined);
        }
        throw error;
    }
}
