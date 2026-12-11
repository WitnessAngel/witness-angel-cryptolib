// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The main entry point for Node.js-compatible runtimes (export condition `node`): the same API, whose default
 * loader reads the WebAssembly file from the package directory, without network access. File URLs given as the
 * source are read from disk too, `fetch` refusing them in Node.js.
 *
 * @module
 */

import { initializeAsync, type FlightboxModuleSource } from "./runtime.js";

export * from "./exports.js";

async function readModuleFile(url: URL): Promise<Uint8Array> {
    const [{ readFile }, { fileURLToPath }] = await Promise.all([import("node:fs/promises"), import("node:url")]);
    return readFile(fileURLToPath(url));
}

function fileUrlOf(source: FlightboxModuleSource): URL | undefined {
    if (source instanceof URL) {
        return source.protocol === "file:" ? source : undefined;
    }
    if (typeof source === "string" && source.startsWith("file:")) {
        return new URL(source);
    }
    return undefined;
}

/**
 * Compile and instantiate the module, once per realm: later calls return the same promise, unless it rejected, in
 * which case they retry. Without `source`, the file `wa_flightbox_wasm_bg.wasm` of the package directory is read;
 * a failure is the internal error, with the original error as `cause`.
 */
export function initFlightbox(source?: FlightboxModuleSource): Promise<void> {
    return initializeAsync(
        source,
        async () => readModuleFile(new URL("./wa_flightbox_wasm_bg.wasm", import.meta.url)),
        async (given) => {
            const fileUrl = fileUrlOf(given);
            return fileUrl === undefined ? given : readModuleFile(fileUrl);
        },
    );
}
