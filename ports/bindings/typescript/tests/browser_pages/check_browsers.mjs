// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Exit status 0 when the Playwright browsers of the browser tests are installed (npx playwright install), 1 otherwise.

import { existsSync } from "node:fs";
import { chromium, firefox, webkit } from "playwright";

const missing = [chromium, firefox, webkit].filter((browserType) => !existsSync(browserType.executablePath()));
for (const browserType of missing) console.log(`Playwright ${browserType.name()} not installed at ${browserType.executablePath()}`);
process.exit(missing.length ? 1 : 0);
