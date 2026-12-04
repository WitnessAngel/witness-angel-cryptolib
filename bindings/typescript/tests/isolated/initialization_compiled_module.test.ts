// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Initialization from a compiled WebAssembly.Module, in a realm of its own (spec "Module instantiation").

import { describe, expect, it } from "vitest";
import { DeviceProfile, encryptPayloadInOneCall, initFlightbox, isFlightboxInitialized } from "#flightbox-test-build";
import { goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";
import { readModuleBytes } from "./module_bytes.ts";

describe("initialization from a compiled module", () => {
    it("instantiates it", async () => {
        const compiled = await WebAssembly.compile(await readModuleBytes());
        await initFlightbox(compiled);
        expect(isFlightboxInitialized()).toBe(true);
        const profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
        expect(encryptPayloadInOneCall(profile, new Uint8Array(10)).length).toBeGreaterThan(10);
        profile.close();
    });
});
