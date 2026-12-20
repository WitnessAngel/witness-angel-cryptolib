// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Module instantiation in a realm of its own (spec "Module instantiation"): every call refused before
// initialization, a failure wrapped with its cause, then a retry from a fetch Response.

import { describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    DeviceProfile,
    FlightboxError,
    FlightboxUuid,
    encryptPayloadInOneCall,
    initFlightbox,
    isFlightboxInitialized,
} from "#flightbox-test-build";
import { expectFlightboxError, expectRejectedWith, goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";
import { readModuleBytes } from "./module_bytes.ts";

describe("initialization", () => {
    it("is required by every other function, which then gives the wrong-state error", () => {
        expect(isFlightboxInitialized()).toBe(false);
        expectFlightboxError(() => DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE)), "WRONG_STATE");
        expectFlightboxError(() => CryptainerEncryptor.createInline({} as never), "WRONG_STATE");
        expectFlightboxError(() => encryptPayloadInOneCall({} as never, new Uint8Array(1)), "WRONG_STATE");
        // Values built without the module stay available
        expect(FlightboxUuid.fromString("12345678-1234-4234-8234-123456789abc").toBytes().length).toBe(16);
    });

    it("wraps a compilation failure as the internal error with its cause, then retries", async () => {
        const failed = initFlightbox(Uint8Array.of(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0xff));
        const error = await expectRejectedWith(failed, "INTERNAL_ERROR");
        expect(error.instanceTerminated).toBe(false);
        expect(error.cause).toBeInstanceOf(WebAssembly.CompileError);
        expect(isFlightboxInitialized()).toBe(false);

        const retried = initFlightbox(
            new Response(await readModuleBytes(), { headers: { "Content-Type": "application/wasm" } }),
        );
        expect(retried).not.toBe(failed);
        await retried;
        expect(isFlightboxInitialized()).toBe(true);
        expect(initFlightbox()).toBe(retried);
        DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE)).close();
    });

    it("keeps its errors instances of the one error class", () => {
        expect(new FlightboxError("INTERNAL_ERROR")).toBeInstanceOf(Error);
    });
});
