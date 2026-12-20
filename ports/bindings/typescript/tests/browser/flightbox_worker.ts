// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Worker example of the README (spec "Synchronous initialization in a worker"): the module's bytes and the
// profile come in one message, the package is initialized synchronously, and chunks come and go with their buffers
// transferred. A trap would terminate this worker's instance only: the page then starts a new worker.
// In an application, import from "@witnessangel/flightbox-wasm" instead of the test build.

import {
    CryptainerEncryptor,
    DeviceProfile,
    FlightboxError,
    initFlightboxSync,
    type EncryptorOptions,
} from "#flightbox-test-build";

type Request =
    | { type: "start"; moduleBytes: ArrayBuffer; profileBytes: ArrayBuffer; options: EncryptorOptions }
    | { type: "chunk"; chunk: ArrayBuffer }
    | { type: "finalize" };

let encryptor: CryptainerEncryptor | undefined;

function handle(request: Request): void {
    switch (request.type) {
        case "start": {
            initFlightboxSync(request.moduleBytes);
            const profile = DeviceProfile.load(new Uint8Array(request.profileBytes));
            encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, request.options);
            profile.close();
            postMessage({ type: "started" });
            break;
        }
        case "chunk": {
            const ciphertext = encryptor!.encryptChunk(new Uint8Array(request.chunk));
            postMessage({ type: "ciphertext", ciphertext }, { transfer: [ciphertext.buffer] });
            break;
        }
        case "finalize": {
            const finished = encryptor!.finalizeCryptainer();
            encryptor!.close();
            encryptor = undefined;
            postMessage(
                { type: "finished", finished },
                { transfer: [finished.document.buffer, finished.remainingPayloadCiphertext.buffer] },
            );
            break;
        }
    }
}

addEventListener("message", (event: MessageEvent<Request>) => {
    try {
        handle(event.data);
    } catch (error) {
        encryptor?.close();
        encryptor = undefined;
        const kind = error instanceof FlightboxError ? error.kind : "INTERNAL_ERROR";
        postMessage({ type: "error", kind, message: String(error) });
    }
});
