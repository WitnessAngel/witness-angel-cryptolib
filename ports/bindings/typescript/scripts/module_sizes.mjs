// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Sizes of the release module and its glue, recorded in the README between markers, and the 10 % growth check
// (design D7, spec "Size regression").
//
// Usage: node module_sizes.mjs record|check|self-test MODULE_DIR README.md
//   MODULE_DIR holds wa_flightbox_wasm_bg.wasm (wasm-opt -Os), wa_flightbox_wasm_bg.Oz.wasm (wasm-opt -Oz) and the
//   glue wa_flightbox_wasm.js;
//   record     rewrites the README section between the markers with the current sizes;
//   check      fails when a current size exceeds its recorded value by more than 10 %;
//   self-test  runs the check on a copy of the module padded by 15 %, which must fail, then on an unpadded copy,
//              which must pass.

import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const BEGIN_MARKER = "<!-- module-sizes:begin -->";
const END_MARKER = "<!-- module-sizes:end -->";
const RECORD_PREFIX = "<!-- module-sizes-record ";
const MAXIMUM_GROWTH = 0.1;
const FILES = [
  ["wasm_os", "wa_flightbox_wasm_bg.wasm", "`.wasm`, `wasm-opt -Os` (shipped)"],
  ["wasm_oz", "wa_flightbox_wasm_bg.Oz.wasm", "`.wasm`, `wasm-opt -Oz` (for comparison)"],
  ["glue_js", "wa_flightbox_wasm.js", "glue `wa_flightbox_wasm.js`"],
];

function measure(moduleDir) {
  const sizes = {};
  for (const [key, fileName] of FILES) {
    const bytes = readFileSync(join(moduleDir, fileName));
    sizes[key] = {
      raw: bytes.length,
      gzip: gzipSync(bytes, { level: 9 }).length,
      brotli: brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
    };
  }
  return sizes;
}

function readRecord(readmeText) {
  const start = readmeText.indexOf(RECORD_PREFIX);
  if (start < 0) throw new Error(`no size record (${RECORD_PREFIX.trim()}) in the README`);
  const end = readmeText.indexOf(" -->", start);
  return JSON.parse(readmeText.slice(start + RECORD_PREFIX.length, end));
}

function renderSection(sizes) {
  const lines = [BEGIN_MARKER, "", "| File | Raw | gzip -9 | Brotli 11 |", "| --- | ---: | ---: | ---: |"];
  for (const [key, , label] of FILES) {
    const { raw, gzip, brotli } = sizes[key];
    lines.push(`| ${label} | ${raw.toLocaleString("en")} | ${gzip.toLocaleString("en")} | ${brotli.toLocaleString("en")} |`);
  }
  lines.push("", `${RECORD_PREFIX}${JSON.stringify(sizes)} -->`, "", END_MARKER);
  return lines.join("\n");
}

function check(moduleDir, readmePath) {
  const recorded = readRecord(readFileSync(readmePath, "utf8"));
  const current = measure(moduleDir);
  const failures = [];
  for (const [key, fileName] of FILES) {
    for (const measureName of ["raw", "gzip", "brotli"]) {
      const before = recorded[key]?.[measureName];
      const now = current[key][measureName];
      if (typeof before !== "number") {
        failures.push(`${fileName} ${measureName}: no recorded value`);
      } else if (now > before * (1 + MAXIMUM_GROWTH)) {
        failures.push(`${fileName} ${measureName}: ${now} bytes, more than 10 % over the recorded ${before}`);
      } else {
        console.log(`${fileName} ${measureName}: ${now} bytes (recorded ${before})`);
      }
    }
  }
  return failures;
}

const [mode, moduleDir, readmePath] = process.argv.slice(2);
if (!["record", "check", "self-test"].includes(mode) || !moduleDir || !readmePath) {
  console.error("usage: node module_sizes.mjs record|check|self-test MODULE_DIR README.md");
  process.exit(2);
}

if (mode === "record") {
  const readmeText = readFileSync(readmePath, "utf8");
  const start = readmeText.indexOf(BEGIN_MARKER);
  const end = readmeText.indexOf(END_MARKER);
  if (start < 0 || end < start) throw new Error(`no ${BEGIN_MARKER} ... ${END_MARKER} section in ${readmePath}`);
  const sizes = measure(moduleDir);
  writeFileSync(readmePath, readmeText.slice(0, start) + renderSection(sizes) + readmeText.slice(end + END_MARKER.length));
  console.log(JSON.stringify(sizes));
} else if (mode === "check") {
  const failures = check(moduleDir, readmePath);
  for (const failure of failures) console.error(`error: ${failure}`);
  process.exit(failures.length ? 1 : 0);
} else {
  const workDir = mkdtempSync(join(tmpdir(), "wa-module-sizes-"));
  try {
    for (const [, fileName] of FILES) copyFileSync(join(moduleDir, fileName), join(workDir, fileName));
    const unpaddedFailures = check(workDir, readmePath);
    const wasmPath = join(workDir, FILES[0][1]);
    const original = readFileSync(wasmPath);
    // Incompressible padding, so that the compressed sizes grow too
    const padding = new Uint8Array(Math.ceil(original.length * 0.15));
    let state = 0x12345678;
    for (let index = 0; index < padding.length; index++) {
      state = (Math.imul(state, 1103515245) + 12345) >>> 0;
      padding[index] = state >>> 24;
    }
    writeFileSync(wasmPath, Buffer.concat([original, padding]));
    const paddedFailures = check(workDir, readmePath);
    if (unpaddedFailures.length) {
      console.error(`error: the unpadded copy fails the check: ${unpaddedFailures.join("; ")}`);
      process.exit(1);
    }
    if (!paddedFailures.some((failure) => failure.startsWith(`${FILES[0][1]} raw`))) {
      console.error("error: a module padded by 15 % passes the size check");
      process.exit(1);
    }
    console.log(`self-test: the padded module is refused (${paddedFailures.join("; ")})`);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
