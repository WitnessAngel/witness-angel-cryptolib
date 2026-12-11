// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// `using` declarations (spec "Scoped disposal"), run where they parse: Node.js 24 and later.

import { beforeAll, describe, expect, it } from "vitest";
import { CryptainerEncryptor, DeviceProfile, initFlightbox } from "#flightbox-test-build";
import { expectFlightboxError, generatedPayload, goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";

beforeAll(async () => {
    await initFlightbox();
});

describe("scoped disposal", () => {
    it("closes an encryptor left unfinalized at the end of its scope", () => {
        let retained: CryptainerEncryptor;
        let retainedProfile: DeviceProfile;
        {
            using profile = DeviceProfile.load(goldenProfile(SINGLE_LAYER_PROFILE));
            using encryptor = CryptainerEncryptor.create(profile, { ciphertextLocation: "offloaded" });
            encryptor.encryptChunk(generatedPayload(10_000));
            retained = encryptor;
            retainedProfile = profile;
        }
        expectFlightboxError(() => retained.encryptChunk(generatedPayload(1)), "WRONG_STATE");
        expectFlightboxError(() => retained.finalize(), "WRONG_STATE");
        expectFlightboxError(() => CryptainerEncryptor.create(retainedProfile), "WRONG_STATE");
        expect(typeof Symbol.dispose).toBe("symbol");
    });
});
