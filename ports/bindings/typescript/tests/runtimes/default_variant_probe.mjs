// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Run by default_variant.test.ts in a fresh process of Deno or Bun: the default variant of the release build's
// main entry point (dist/index.js), whose initialization without arguments fetches its file: URL.
// Arguments: the profile file. Prints a JSON line.

import { readFile } from "node:fs/promises";
import { DeviceProfile, encryptPayloadInOneCall, initFlightbox } from "../../dist/index.js";

await initFlightbox();
const profile = DeviceProfile.load(new Uint8Array(await readFile(process.argv[process.argv.length - 1])));
const cryptainer = encryptPayloadInOneCall(profile, new Uint8Array(1000), undefined, { documentFormat: "cbor" });
profile.close();
console.log(JSON.stringify({ length: cryptainer.length }));
