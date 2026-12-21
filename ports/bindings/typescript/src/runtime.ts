// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Internal: initialization of the realm's instance, and the wrapper of every call into it (design D6,
 * "Instantiation" and "Termination").
 *
 * @module
 */

import initializeGlue, {
    initSync as initializeGlueSync,
    WasmError,
    error_kind_status_names,
    flightbox_file_suffix,
    offloaded_payload_suffix,
    temporary_file_suffix,
    type InitInput,
} from "./wa_flightbox_wasm.js";
import { FLIGHTBOX_ERROR_KINDS } from "./error_kinds.js";
import { FlightboxError, isFlightboxErrorKind } from "./errors.js";

/** What the asynchronous initialization accepts as the module. */
export type FlightboxModuleSource = URL | string | Response | BufferSource | WebAssembly.Module;

/** What the synchronous initialization accepts as the module. */
export type FlightboxSyncModuleSource = BufferSource | WebAssembly.Module;

/** The suffix appended to the cryptainer file name for its offloaded payload file. */
export const OFFLOADED_PAYLOAD_SUFFIX = ".payload";

/** The suffix of a flightbox file name (`clip.flightbox`), in lowercase. */
export const FLIGHTBOX_FILE_SUFFIX = ".flightbox";

/**
 * The suffix appended to the name of a flightbox file while it is written (`clip.flightbox~`): the file gets its
 * final name once its tail is committed.
 */
export const TEMPORARY_FILE_SUFFIX = "~";

let initialized = false;
let initialization: Promise<void> | undefined;
/** The trap that terminated the instance, once one happened. */
let termination: { cause: unknown } | undefined;

function initializationFailure(cause: unknown): FlightboxError {
    if (cause instanceof FlightboxError) {
        return cause;
    }
    return new FlightboxError("INTERNAL_ERROR", {
        detail: "the WebAssembly module could not be fetched, compiled or instantiated",
        cause,
    });
}

/** Check that the module and this layer were built from the same error list and suffixes. */
function checkModuleConstants(): void {
    let statusNames: string[];
    let payloadSuffix: string;
    let flightboxSuffix: string;
    let temporarySuffix: string;
    try {
        statusNames = error_kind_status_names();
        payloadSuffix = offloaded_payload_suffix();
        flightboxSuffix = flightbox_file_suffix();
        temporarySuffix = temporary_file_suffix();
    } catch (error) {
        throw markTerminated(error);
    }
    const expected = FLIGHTBOX_ERROR_KINDS.map((kind) => `WA_STATUS_${kind}`);
    if (statusNames.length !== expected.length || statusNames.some((name, index) => name !== expected[index])) {
        throw new FlightboxError("INTERNAL_ERROR", {
            detail: "the WebAssembly module and the TypeScript layer were built from different error lists",
        });
    }
    if (payloadSuffix !== OFFLOADED_PAYLOAD_SUFFIX) {
        throw new FlightboxError("INTERNAL_ERROR", {
            detail: "the WebAssembly module and the TypeScript layer disagree on the payload file suffix",
        });
    }
    if (flightboxSuffix !== FLIGHTBOX_FILE_SUFFIX || temporarySuffix !== TEMPORARY_FILE_SUFFIX) {
        throw new FlightboxError("INTERNAL_ERROR", {
            detail: "the WebAssembly module and the TypeScript layer disagree on the flightbox file suffixes",
        });
    }
}

/**
 * @internal The asynchronous initialization: `defaultSource` gives the module when `source` is undefined, `resolveSource`
 * may turn a caller's source into another one (file URLs under Node.js).
 */
export function initializeAsync(
    source: FlightboxModuleSource | undefined,
    defaultSource: () => Promise<InitInput>,
    resolveSource: (source: FlightboxModuleSource) => Promise<InitInput> = async (given) => given,
): Promise<void> {
    if (termination !== undefined) {
        return Promise.reject(terminatedError());
    }
    if (initialization !== undefined) {
        return initialization;
    }
    if (initialized) {
        initialization = Promise.resolve();
        return initialization;
    }
    const attempt = (async () => {
        try {
            const input = source === undefined ? await defaultSource() : await resolveSource(source);
            await initializeGlue({ module_or_path: input });
        } catch (error) {
            throw initializationFailure(error);
        }
        checkModuleConstants();
        initialized = true;
    })();
    initialization = attempt;
    attempt.catch(() => {
        if (initialization === attempt) {
            initialization = undefined;
        }
    });
    return attempt;
}

/** The synchronous initialization, from the module's bytes or a compiled module. */
export function initializeSync(source: FlightboxSyncModuleSource): void {
    if (termination !== undefined) {
        throw terminatedError();
    }
    if (initialized) {
        return;
    }
    const isModule = typeof WebAssembly.Module === "function" && source instanceof WebAssembly.Module;
    if (!isModule && !ArrayBuffer.isView(source) && !(source instanceof ArrayBuffer)) {
        throw new FlightboxError("INVALID_ARGUMENT", {
            location: "source",
            detail: "the synchronous initialization takes the module's bytes or a WebAssembly.Module",
        });
    }
    try {
        initializeGlueSync({ module: source });
    } catch (error) {
        throw initializationFailure(error);
    }
    checkModuleConstants();
    initialized = true;
}

/** Whether the instance of this realm is initialized. */
export function isInitialized(): boolean {
    return initialized;
}

/** Whether the instance of this realm trapped. */
export function isTerminated(): boolean {
    return termination !== undefined;
}

function terminatedError(): FlightboxError {
    return new FlightboxError("INTERNAL_ERROR", {
        detail: "the WebAssembly instance trapped earlier: nothing of the package works in this realm any more, "
            + "a new realm (a new worker, page or process) is needed",
        cause: termination?.cause,
        instanceTerminated: true,
    });
}

function markTerminated(cause: unknown): FlightboxError {
    termination ??= { cause };
    return new FlightboxError("INTERNAL_ERROR", {
        detail: "the WebAssembly instance trapped: nothing of the package works in this realm any more",
        cause,
        instanceTerminated: true,
    });
}

/** @internal Refuse a call before initialization or after a trap, without entering WebAssembly. */
export function enterModule(): void {
    if (termination !== undefined) {
        throw terminatedError();
    }
    if (!initialized) {
        throw new FlightboxError("WRONG_STATE", {
            detail: "the WebAssembly module is not initialized: await initFlightbox() first",
        });
    }
}

/** The error of the package for an exception thrown by a call into the glue. */
function convertModuleException(exception: unknown): FlightboxError {
    if (exception instanceof FlightboxError) {
        return exception;
    }
    if (exception instanceof WasmError) {
        let converted: FlightboxError;
        try {
            const statusName = exception.status_name;
            const kind = statusName.startsWith("WA_STATUS_") ? statusName.slice("WA_STATUS_".length) : "";
            const cause: unknown = exception.cause;
            converted = new FlightboxError(isFlightboxErrorKind(kind) ? kind : "INTERNAL_ERROR", {
                location: exception.location,
                cause,
            });
            exception.free();
        } catch (error) {
            return markTerminated(error);
        }
        return converted;
    }
    // A `WebAssembly.RuntimeError` (a trap), or an exception of the glue: the instance's state is unknown
    return markTerminated(exception);
}

/** @internal Run `operation`, which calls into the glue, turning what it throws into the package's error. */
export function callModule<T>(operation: () => T): T {
    enterModule();
    try {
        return operation();
    } catch (exception) {
        throw convertModuleException(exception);
    }
}

/** @internal Release a glue object without throwing, and without entering a terminated instance. */
export function releaseModuleObject(release: () => void): void {
    if (termination !== undefined || !initialized) {
        return;
    }
    try {
        release();
    } catch (exception) {
        convertModuleException(exception);
    }
}
