// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Synchronous initialization from bytes, in a realm of its own (spec "Module instantiation"); the asynchronous
// initialization then resolves at once.

import { describe, expect, it } from "vitest";
import { DeviceProfile, initFlightbox, initFlightboxSync, isFlightboxInitialized } from "#flightbox-test-build";
import { expectFlightboxError, goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";
import { readModuleBytes } from "./module_bytes.ts";

describe("synchronous initialization", () => {
    it("wraps a failure, then initializes from bytes", async () => {
        const bytes = await readModuleBytes();
        const error = expectFlightboxError(() => initFlightboxSync(bytes.subarray(0, 100)), "INTERNAL_ERROR");
        expect(error.cause).toBeInstanceOf(WebAssembly.CompileError);
        expect(isFlightboxInitialized()).toBe(false);
        initFlightboxSync(bytes);
        expect(isFlightboxInitialized()).toBe(true);
        initFlightboxSync(bytes);
        DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE)).close();
        await initFlightbox();
    });
});
