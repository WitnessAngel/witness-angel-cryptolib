// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The bytes of the test build's module, read from disk under Node.js and fetched in browsers.

const MODULE_URL = new URL("../../dist-test/wa_flightbox_wasm_bg.wasm", import.meta.url);

export async function readModuleBytes(): Promise<Uint8Array> {
    if (MODULE_URL.protocol === "file:") {
        const { readFile } = await import("node:fs/promises");
        return new Uint8Array(await readFile(MODULE_URL));
    }
    const response = await fetch(MODULE_URL);
    if (!response.ok) throw new Error(`${MODULE_URL}: HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
}
