// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The script of the page scenarios: the package at the path given by the "package" query parameter, initialized
// without arguments, so that the module is fetched from beside the package's JavaScript (spec "Default location in
// a browser"); the outcome in window.scenarioResult.

const packagePath = new URL(import.meta.url).searchParams.get("package");

async function run() {
    const flightbox = await import(`${packagePath}/dist/index.js`);
    try {
        await flightbox.initFlightbox();
        const response = await fetch("/profile.cbor");
        const profile = flightbox.DeviceProfile.load(new Uint8Array(await response.arrayBuffer()));
        const cryptainer = flightbox.encryptPayloadInOneCall(profile, new Uint8Array(1000));
        profile.close();
        return { ok: true, length: cryptainer.length };
    } catch (error) {
        return {
            ok: false,
            isFlightboxError: error instanceof flightbox.FlightboxError,
            kind: error?.kind,
            message: String(error),
            causeName: error?.cause?.name,
            causeMessage: String(error?.cause?.message ?? ""),
        };
    }
}

run().then(
    (result) => {
        window.scenarioResult = result;
    },
    (error) => {
        window.scenarioResult = { ok: false, message: `the package did not load: ${error}` };
    },
);
