// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// A page importing the package by its name, built by Vite without plugins (spec "Bundled page"): Vite emits the
// .wasm file as an asset from the package's new URL(..., import.meta.url).

import { DeviceProfile, encryptPayloadInOneCall, initFlightbox } from "@witnessangel/flightbox-wasm";

async function encryptSample() {
    await initFlightbox();
    const response = await fetch(new URL("./profile.cbor", document.baseURI));
    const profile = DeviceProfile.load(new Uint8Array(await response.arrayBuffer()));
    try {
        const payload = new TextEncoder().encode("A recording made in a browser.");
        return encryptPayloadInOneCall(profile, payload, undefined, { documentFormat: "cbor" });
    } finally {
        profile.close();
    }
}

encryptSample().then(
    (cryptainer) => {
        window.scenarioResult = { ok: true, length: cryptainer.length };
        document.getElementById("status").textContent = `Cryptainer of ${cryptainer.length} bytes created.`;
    },
    (error) => {
        window.scenarioResult = { ok: false, kind: error?.kind, message: String(error) };
        document.getElementById("status").textContent = String(error);
    },
);
