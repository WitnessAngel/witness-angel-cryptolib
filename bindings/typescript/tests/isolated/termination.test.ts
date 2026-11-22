// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Instance termination, in a realm of its own (spec "Trap during a chunk").

import { describe, expect, it } from "vitest";
import {
    CryptainerEncryptor,
    DeviceProfile,
    FlightboxError,
    encryptPayloadInOneCall,
    initFlightbox,
    initFlightboxSync,
    isFlightboxTerminated,
} from "#flightbox-test-build";
import { triggerTrapOnNextChunk } from "#flightbox-test-build/testing";
import { goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";
import { readModuleBytes } from "./module_bytes.ts";

function thrownBy(operation: () => unknown): FlightboxError {
    try {
        operation();
    } catch (error) {
        expect(error).toBeInstanceOf(FlightboxError);
        return error as FlightboxError;
    }
    throw new Error("nothing thrown");
}

describe("a trap during a chunk", () => {
    it("terminates the instance for every object and every new load", async () => {
        await initFlightbox();
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        const trapping = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
        const other = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
        other.encryptChunk(new Uint8Array(100));
        triggerTrapOnNextChunk(trapping);

        const trap = thrownBy(() => trapping.encryptChunk(new Uint8Array(10)));
        expect(trap.kind).toBe("INTERNAL_ERROR");
        expect(trap.instanceTerminated).toBe(true);
        expect(trap.cause).toBeInstanceOf(WebAssembly.RuntimeError);
        expect(isFlightboxTerminated()).toBe(true);

        // Without entering WebAssembly: the same marked error, whose cause is the first trap
        const bytes = await readModuleBytes();
        const later = [
            thrownBy(() => other.encryptChunk(new Uint8Array(10))),
            thrownBy(() => other.finalize()),
            thrownBy(() => trapping.encryptChunk(new Uint8Array(10))),
            thrownBy(() => DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE))),
            thrownBy(() => CryptainerEncryptor.create(profile)),
            thrownBy(() => encryptPayloadInOneCall(profile, new Uint8Array(1))),
            thrownBy(() => initFlightboxSync(bytes)),
        ];
        for (const error of later) {
            expect(error.kind).toBe("INTERNAL_ERROR");
            expect(error.instanceTerminated).toBe(true);
            expect(error.cause).toBe(trap.cause);
        }
        let rejection: unknown;
        await initFlightbox().catch((error: unknown) => {
            rejection = error;
        });
        expect((rejection as FlightboxError).instanceTerminated).toBe(true);
        // Closing never throws, and never enters the terminated instance
        other.close();
        trapping.close();
        profile.close();
    });
});
