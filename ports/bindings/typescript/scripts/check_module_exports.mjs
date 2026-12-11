// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The exports of a module equal to an allowlist (design D4, spec "Release artifact without the test option").
// Usage: node check_module_exports.mjs MODULE.wasm ALLOWLIST.txt
// Exit status 0 when they are equal, 1 otherwise, naming each export missing from either side.

import { readFileSync } from "node:fs";

const [modulePath, allowlistPath] = process.argv.slice(2);
if (!modulePath || !allowlistPath) {
  console.error("usage: node check_module_exports.mjs MODULE.wasm ALLOWLIST.txt");
  process.exit(2);
}

const module = new WebAssembly.Module(readFileSync(modulePath));
const actual = new Set(WebAssembly.Module.exports(module).map((entry) => `${entry.kind} ${entry.name}`));
const allowed = new Set(
  readFileSync(allowlistPath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#")),
);

const unexpected = [...actual].filter((name) => !allowed.has(name)).sort();
const missing = [...allowed].filter((name) => !actual.has(name)).sort();
for (const name of unexpected) console.error(`export not in the allowlist: ${name}`);
for (const name of missing) console.error(`allowlisted export missing: ${name}`);
if (unexpected.length || missing.length) {
  console.error(`${modulePath}: exports differ from ${allowlistPath}`);
  process.exit(1);
}
console.log(`${modulePath}: ${actual.size} exports, as allowlisted`);
