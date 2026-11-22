// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The main entry point, as resolved for browsers and bundlers (export condition `default`): it imports no Node.js
 * built-in module, and fetches the WebAssembly file from beside this module unless given one.
 *
 * @module
 */

import { initializeAsync, type FlightboxModuleSource } from "./runtime.js";

export * from "./exports.js";

/**
 * Fetch, compile and instantiate the module, once per realm: later calls return the same promise, unless it
 * rejected, in which case they retry. Without `source`, the file `wa_flightbox_wasm_bg.wasm` beside this module is
 * fetched; a failure is the internal error, with the engine's error as `cause`.
 */
export function initFlightbox(source?: FlightboxModuleSource): Promise<void> {
    return initializeAsync(source, async () => new URL("./wa_flightbox_wasm_bg.wasm", import.meta.url));
}
