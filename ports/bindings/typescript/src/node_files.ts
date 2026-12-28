// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Cryptainer files for Node.js-compatible runtimes (entry point `./node`, design D6), following sections 7.3, 9 and
 * 11.1 (rule 14) of the encryptor specification as the Rust command-line tool does: basenames in Unicode NFC, suffix
 * normalization, no overwriting, the payload file flushed to storage before the cryptainer file is created, and the
 * removal of the files created when anything fails. Flightbox files follow sections 5.1 and 11.3 of the flightbox
 * file format specification: a temporary name, two commits, and a renaming that replaces no file.
 *
 * @module
 */

import type { FileHandle } from "node:fs/promises";

import {
    CryptainerEncryptor,
    checkCreation,
    type CheckedCreation,
    type CryptainerLayout,
    type DeviceProfile,
    type FinishedCryptainer,
} from "./api.js";
import { FlightboxError, invalidArgument } from "./errors.js";
import { cryptainerFileName, fileNameOfStem, flightboxFileName, normalizeCryptainerBasename } from "./file_names.js";
import type { CryptainerMetadata } from "./metadata.js";
import type { EncryptorOptions } from "./options.js";
import { OFFLOADED_PAYLOAD_SUFFIX, TEMPORARY_FILE_SUFFIX } from "./runtime.js";

export { cryptainerFileName, flightboxFileName, normalizeCryptainerBasename };
export type { CryptainerLayout };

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
    /**
     * The file name without suffix, converted to Unicode NFC; then one trailing `.crypt`, `.crypt.json`, `.crypt.cbor`
     * or `.flightbox`, in any ASCII letter case, is dropped, and never a second one, as by {@link cryptainerFileName}
     * and {@link flightboxFileName}: `clip.crypt.json.crypt` gives `clip.crypt.json.crypt.json`. The directory is used
     * as given. What is left must be a file name: not empty, `.` or `..`, without `/`, `\` or NUL, and, on Windows,
     * without `:`, which would name an NTFS alternate data stream; the invalid-argument error at `basename` otherwise.
     */
    basename: string;
    /**
     * Where the payload ciphertext goes: into the cryptainer file (`"inline"`, the default), into a payload file of
     * its own, `<cryptainer file>.payload` (`"offloaded"`), or with the cryptainer into a single flightbox file,
     * `<basename>.flightbox`, written as the payload is encrypted (`"flightboxFile"`). It replaces the `offloaded`
     * boolean of earlier versions, which is refused.
     */
    layout?: CryptainerLayout;
    /** The encryptor options; with the flightbox file layout, `documentFormat` is `"cbor"` or omitted. */
    options?: EncryptorOptions;
    /** The size of the reads of `inputPath`, 1 MiB by default. */
    readChunkSize?: number;
}

/** The files written by {@link encryptToFiles}. */
export interface EncryptedFiles {
    /** The cryptainer file, or the flightbox file. */
    cryptainerPath: string;
    /** The payload file, `null` for an inline cryptainer and for a flightbox file. */
    payloadPath: string | null;
    /**
     * The finalization result (its `remainingPayloadCiphertext` is already written to the payload file, and its
     * `remainingFileBytes` to the flightbox file).
     */
    finished: FinishedCryptainer;
}

type FileSystem = typeof import("node:fs/promises");

const DEFAULT_READ_CHUNK_SIZE = 1024 * 1024;

const CRYPTAINER_LAYOUTS: readonly CryptainerLayout[] = ["inline", "offloaded", "flightboxFile"];

function sinkFailure(path: string, cause: unknown): FlightboxError {
    return new FlightboxError("SINK_WRITE_FAILURE", { detail: `cannot write ${path}`, cause });
}

function fileExists(path: string): FlightboxError {
    return sinkFailure(path, Object.assign(new Error(`${path} already exists`), { code: "EEXIST" }));
}

function errorCode(error: unknown): unknown {
    return typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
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

/** The payload of {@link encryptToFiles}: the chunks read from its file, or those given. */
class PayloadSource {
    readonly #source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
    readonly #location: string;
    readonly #inputHandle: FileHandle | undefined;
    #iterator: AsyncIterator<Uint8Array> | Iterator<Uint8Array> | undefined;
    #isFinished = false;

    private constructor(source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>, location: string, inputHandle?: FileHandle) {
        this.#source = source;
        this.#location = location;
        this.#inputHandle = inputHandle;
    }

    /** The source of `inputPath`, opened here (the invalid-argument error if it cannot be), else that of `input`. */
    static async open(
        fs: FileSystem,
        inputPath: string | undefined,
        input: AsyncIterable<Uint8Array> | Iterable<Uint8Array> | undefined,
        readChunkSize: number,
    ): Promise<PayloadSource> {
        if (inputPath === undefined) {
            return new PayloadSource(input as AsyncIterable<Uint8Array> | Iterable<Uint8Array>, "input");
        }
        let inputHandle: FileHandle;
        try {
            inputHandle = await fs.open(inputPath, "r");
        } catch (error) {
            throw new FlightboxError("INVALID_ARGUMENT", { location: "inputPath", detail: "cannot open", cause: error });
        }
        return new PayloadSource(readFileChunks(inputHandle, readChunkSize), "inputPath", inputHandle);
    }

    /** The next chunk, `undefined` at the end; a failure of the source is the invalid-argument error, with it as cause. */
    async next(): Promise<Uint8Array | undefined> {
        if (this.#iterator === undefined) {
            const source = this.#source;
            this.#iterator = Symbol.asyncIterator in source
                ? (source as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]()
                : (source as Iterable<Uint8Array>)[Symbol.iterator]();
        }
        let next: IteratorResult<Uint8Array>;
        try {
            next = await this.#iterator.next();
        } catch (error) {
            // A source that threw is finished: it is not closed as well
            this.#isFinished = true;
            throw new FlightboxError("INVALID_ARGUMENT", {
                location: this.#location, detail: "reading the payload failed", cause: error,
            });
        }
        if (next.done === true) {
            this.#isFinished = true;
            return undefined;
        }
        return next.value;
    }

    /**
     * Release the source, ignoring errors: as a for-await loop left early does, a source not read to its end
     * releases what it holds (its file, its stream); the payload file is closed.
     */
    async release(): Promise<void> {
        if (this.#iterator !== undefined && !this.#isFinished) {
            this.#isFinished = true;
            try {
                await this.#iterator.return?.();
            } catch {
                // The error that stopped the encryption is the one reported
            }
        }
        await this.#inputHandle?.close().catch(() => undefined);
    }
}

/**
 * Encrypt a payload file, or chunks, into files of `outputDirectory`, with the layout given: a cryptainer file
 * (`"inline"`), a cryptainer file and its payload file (`"offloaded"`), or a flightbox file (`"flightboxFile"`).
 * Existing files are never overwritten: an existing output is refused before anything is encrypted, with the sink
 * write failure whose `cause` has the code `EEXIST`, the file being left unchanged. Errors: the invalid-argument error
 * for the parameters and for a payload that cannot be read (the read error as `cause`), the sink write failure for
 * the files (the file system error as `cause`), and those of the encryptor; the files created are then deleted. On
 * Windows, a basename whose stem holds `:` is refused with the invalid-argument error at `basename` before any file
 * is created, since it would name an NTFS alternate data stream of another file.
 *
 * A flightbox file is written as `<basename>.flightbox~`, created exclusively (an existing one is refused too) once
 * the encryptor exists, so that a creation failing its checks creates no file. The file is committed to its storage
 * device (`FileHandle.sync()`) after the label and the head, before the first chunk is read, and after the tail;
 * each chunk is handed to the operating system as it is encrypted. It is then renamed to `<basename>.flightbox`
 * without replacing a file of that name, which another program may have created meanwhile (the sink write failure
 * with `EEXIST`): a hard link to the final name, which fails if it exists, then the removal of the temporary name.
 * On a file system without hard links, the absence of the final file is checked, then the file renamed: a file
 * created there between both steps would be replaced. The directory is then committed (POSIX systems).
 */
export async function encryptToFiles(parameters: EncryptToFilesParameters): Promise<EncryptedFiles> {
    // The parameters and the options are read once, before the first await: the file names, the payload file and
    // the encryptor all follow that reading, whatever the caller changes afterwards (review of 2026-11-23)
    const { profile, metadata, inputPath, input, outputDirectory, basename, layout: givenLayout } = parameters;
    if ("offloaded" in parameters) {
        throw invalidArgument("offloaded", 'this parameter was removed: give layout "inline", "offloaded" or "flightboxFile"');
    }
    if ((inputPath === undefined) === (input === undefined)) {
        throw invalidArgument("inputPath", "exactly one of inputPath and input is expected");
    }
    if (typeof outputDirectory !== "string" || outputDirectory === "") {
        throw invalidArgument("outputDirectory", "a directory path is expected");
    }
    if (typeof basename !== "string") {
        throw invalidArgument("basename", "a file name is expected");
    }
    // The file names are built from this stem, the string checked, without normalizing it again: one typed suffix
    // only is removed, as by cryptainerFileName(basename, ...) and flightboxFileName(basename) (review finding TS-PAR-1)
    const stem = normalizeCryptainerBasename(basename);
    if (stem === "" || stem === "." || stem === ".." || /[\\/]/.test(stem) || stem.includes("\0")) {
        throw invalidArgument("basename", "a file name without directory is expected");
    }
    const readChunkSize = parameters.readChunkSize ?? DEFAULT_READ_CHUNK_SIZE;
    if (!Number.isSafeInteger(readChunkSize) || readChunkSize < 1) {
        throw invalidArgument("readChunkSize", "a positive integer is expected");
    }
    const layout = givenLayout === undefined ? "inline" : givenLayout;
    if (!CRYPTAINER_LAYOUTS.includes(layout)) {
        throw invalidArgument("layout", 'one of "inline", "offloaded", "flightboxFile" is expected');
    }
    const creation = checkCreation(profile, metadata, parameters.options, layout);
    const [fs, path] = await Promise.all([import("node:fs/promises"), import("node:path")]);
    if (path.sep === "\\" && stem.includes(":")) {
        // On Windows, `name:stream` would write an alternate data stream of a file `name`, not a file of its own
        throw invalidArgument("basename", "a file name without a colon is expected on Windows");
    }
    if (layout === "flightboxFile") {
        const flightboxPath = path.join(outputDirectory, fileNameOfStem(stem, "flightboxFile"));
        for (const outputPath of [flightboxPath, flightboxPath + TEMPORARY_FILE_SUFFIX]) {
            await refuseExistingFile(fs, outputPath);
        }
        const source = await PayloadSource.open(fs, inputPath, input, readChunkSize);
        // Directories are committed on POSIX systems only
        const directoryPath = path.sep === "\\" ? null : path.dirname(flightboxPath);
        return encryptToFlightboxFile(fs, directoryPath, creation, source, flightboxPath);
    }

    const cryptainerPath = path.join(outputDirectory, fileNameOfStem(stem, creation.options.documentFormat));
    const payloadPath = layout === "offloaded" ? cryptainerPath + OFFLOADED_PAYLOAD_SUFFIX : null;
    for (const outputPath of payloadPath === null ? [cryptainerPath] : [payloadPath, cryptainerPath]) {
        await refuseExistingFile(fs, outputPath);
    }

    const created: string[] = [];
    const handles: FileHandle[] = [];
    let encryptor: CryptainerEncryptor | undefined;
    const openNew = async (outputPath: string): Promise<FileHandle> => {
        const handle = await openNewFile(fs, outputPath);
        created.push(outputPath);
        handles.push(handle);
        return handle;
    };
    const syncAndClose = async (handle: FileHandle, outputPath: string): Promise<void> => {
        await syncFile(handle, outputPath);
        handles.splice(handles.indexOf(handle), 1);
        try {
            await handle.close();
        } catch (error) {
            throw sinkFailure(outputPath, error);
        }
    };

    const source = await PayloadSource.open(fs, inputPath, input, readChunkSize);
    try {
        encryptor = CryptainerEncryptor.createChecked(creation, layout);
        const payloadHandle = payloadPath === null ? undefined : await openNew(payloadPath);
        for (let chunk = await source.next(); chunk !== undefined; chunk = await source.next()) {
            const output = encryptor.encryptChunk(chunk);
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
        await source.release();
        return { cryptainerPath, payloadPath, finished };
    } catch (error) {
        encryptor?.close();
        await source.release();
        for (const handle of handles.splice(0)) {
            await handle.close().catch(() => undefined);
        }
        for (const createdPath of created) {
            await fs.unlink(createdPath).catch(() => undefined);
        }
        throw error;
    }
}

/**
 * The flightbox file layout of {@link encryptToFiles}, whose checks are done, writing `flightboxPath`, then
 * committing `directoryPath` (`null` on Windows).
 */
async function encryptToFlightboxFile(
    fs: FileSystem,
    directoryPath: string | null,
    creation: CheckedCreation,
    source: PayloadSource,
    flightboxPath: string,
): Promise<EncryptedFiles> {
    const temporaryPath = flightboxPath + TEMPORARY_FILE_SUFFIX;
    let encryptor: CryptainerEncryptor | undefined;
    let handle: FileHandle | undefined;
    let isTemporaryFileCreated = false;
    let isRenamed = false;
    try {
        encryptor = CryptainerEncryptor.createChecked(creation, "flightboxFile");
        handle = await openNewFile(fs, temporaryPath);
        isTemporaryFileCreated = true;
        // First commit: the label and the head, holding the wrapped keys, before any chunk is read
        await writeTo(handle, temporaryPath, encryptor.flightboxFileHead as Uint8Array);
        await syncFile(handle, temporaryPath);
        for (let chunk = await source.next(); chunk !== undefined; chunk = await source.next()) {
            const output = encryptor.encryptChunk(chunk);
            if (output.length > 0) {
                await writeTo(handle, temporaryPath, output);
            }
        }
        const finished = encryptor.finalizeCryptainer();
        encryptor.close();
        encryptor = undefined;
        // Second commit: the last chunk and the tail
        await writeTo(handle, temporaryPath, finished.remainingFileBytes as Uint8Array);
        await syncFile(handle, temporaryPath);
        const closing = handle;
        handle = undefined;
        try {
            await closing.close();
        } catch (error) {
            throw sinkFailure(temporaryPath, error);
        }
        await renameWithoutReplacement(fs, temporaryPath, flightboxPath);
        isRenamed = true;
        if (directoryPath !== null) {
            await syncDirectory(fs, directoryPath);
        }
        await source.release();
        return { cryptainerPath: flightboxPath, payloadPath: null, finished };
    } catch (error) {
        encryptor?.close();
        await source.release();
        await handle?.close().catch(() => undefined);
        if (isRenamed) {
            await fs.unlink(flightboxPath).catch(() => undefined);
        } else if (isTemporaryFileCreated) {
            await fs.unlink(temporaryPath).catch(() => undefined);
        }
        throw error;
    }
}

/**
 * The sink write failure with `EEXIST` if something exists at `path` (a symbolic link included): an early refusal
 * only, the exclusive creation of the files and the renaming without replacement being what guarantees that
 * nothing is overwritten.
 */
async function refuseExistingFile(fs: FileSystem, path: string): Promise<void> {
    const existing = await fs.lstat(path).catch(() => undefined);
    if (existing !== undefined) {
        throw fileExists(path);
    }
}

/** A new file at `path`, created exclusively: the sink write failure (`EEXIST` if it exists) otherwise. */
async function openNewFile(fs: FileSystem, path: string): Promise<FileHandle> {
    try {
        return await fs.open(path, "wx");
    } catch (error) {
        throw sinkFailure(path, error);
    }
}

async function writeTo(handle: FileHandle, path: string, bytes: Uint8Array): Promise<void> {
    try {
        await writeAll(handle, bytes);
    } catch (error) {
        throw sinkFailure(path, error);
    }
}

/** Commit the file to its storage device. */
async function syncFile(handle: FileHandle, path: string): Promise<void> {
    try {
        await handle.sync();
    } catch (error) {
        throw sinkFailure(path, error);
    }
}

/**
 * Rename `sourcePath` to `destinationPath`, failing with the sink write failure and `EEXIST` when something exists
 * there, which is left as it is: a hard link to the new name, which fails if it exists, then the removal of the old
 * name. Where hard links cannot be made, the target is checked, then the file renamed.
 */
async function renameWithoutReplacement(fs: FileSystem, sourcePath: string, destinationPath: string): Promise<void> {
    try {
        await fs.link(sourcePath, destinationPath);
    } catch (error) {
        if (errorCode(error) === "EEXIST") {
            throw sinkFailure(destinationPath, error);
        }
        // No hard link on this file system: a file created at the target between both steps would be replaced
        await refuseExistingFile(fs, destinationPath);
        try {
            await fs.rename(sourcePath, destinationPath);
        } catch (renameError) {
            throw sinkFailure(destinationPath, renameError);
        }
        return;
    }
    try {
        await fs.unlink(sourcePath);
    } catch (error) {
        // Undone: the file is left under its temporary name only
        await fs.unlink(destinationPath).catch(() => undefined);
        throw sinkFailure(sourcePath, error);
    }
}

/**
 * Commit a directory to its storage device (POSIX systems), so that a renaming in it survives a power loss; a file
 * system that cannot sync a directory (`EINVAL`) is accepted.
 */
async function syncDirectory(fs: FileSystem, directoryPath: string): Promise<void> {
    let handle: FileHandle | undefined;
    try {
        handle = await fs.open(directoryPath, "r");
        await handle.sync();
    } catch (error) {
        if (errorCode(error) !== "EINVAL") {
            throw sinkFailure(directoryPath, error);
        }
    } finally {
        await handle?.close().catch(() => undefined);
    }
}
