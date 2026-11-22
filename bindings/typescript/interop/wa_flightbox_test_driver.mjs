// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The wasm32-wasip1 build of the Rust test driver, run under node:wasi (design D11; see wasi_launcher.mjs).

import { runWasiTool } from "./wasi_launcher.mjs";

await runWasiTool(new URL("./wa_flightbox_test_driver.wasm", import.meta.url), "wa_flightbox_test_driver");
