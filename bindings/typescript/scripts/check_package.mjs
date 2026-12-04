// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Checks of the package (design D7, task 7.5, spec "No runtime dependency"):
// - the manifest: private, GPL-2.0-or-later, an ES module, no runtime dependency of any kind;
// - the `npm pack --dry-run` file list: the files of dist/ that design D7 lists, and nothing of src/, dist/testing/
//   or dist-test/;
// - every target of the "exports" map is packed;
// - the main entry point's default variant imports no Node.js built-in module, directly or through its imports;
// - the published declarations do not refer to the glue's private types.
// Usage: node check_package.mjs PACKAGE_DIR

import { execSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";

const packageDir = process.argv[2];
if (!packageDir) {
  console.error("usage: node check_package.mjs PACKAGE_DIR");
  process.exit(2);
}
const failures = [];
const manifest = JSON.parse(readFileSync(join(packageDir, "package.json"), "utf8"));

// Manifest
for (const field of ["dependencies", "peerDependencies", "optionalDependencies", "bundleDependencies", "bundledDependencies"]) {
  if (field in manifest) failures.push(`package.json has "${field}"`);
}
if (manifest.private !== true) failures.push('package.json lacks "private": true');
if (manifest.license !== "GPL-2.0-or-later") failures.push(`package.json licence is ${manifest.license}`);
if (manifest.type !== "module") failures.push('package.json lacks "type": "module"');
if ("scripts" in manifest) {
  for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
    if (hook in manifest.scripts) failures.push(`package.json has an install-time script "${hook}"`);
  }
}

// Packed files
// One command string (npm is a .cmd script on Windows, which needs a shell), without arguments from outside
const packOutput = execSync("npm pack --dry-run --json --ignore-scripts", { cwd: packageDir, encoding: "utf8" });
const packedFiles = new Set(JSON.parse(packOutput)[0].files.map((file) => file.path.replaceAll("\\", "/")));
const expectedFiles = [
  "package.json",
  "README.md",
  "dist/index.js",
  "dist/index.d.ts",
  "dist/index.node.js",
  "dist/index.node.d.ts",
  "dist/web_streams.js",
  "dist/web_streams.d.ts",
  "dist/node_files.js",
  "dist/node_files.d.ts",
  "dist/wa_flightbox_wasm.js",
  "dist/wa_flightbox_wasm_bg.wasm",
];
for (const file of expectedFiles) {
  if (!packedFiles.has(file)) failures.push(`${file} is not packed`);
}
for (const file of packedFiles) {
  if (!/^(package\.json|README\.md|dist\/[^/]+)$/.test(file)) failures.push(`unexpected packed file ${file}`);
  if (file.startsWith("dist/testing/") || file.startsWith("dist-test/") || file.startsWith("src/")) {
    failures.push(`${file} is packed`);
  }
}

// Export targets
function collectTargets(value, targets) {
  if (typeof value === "string") targets.push(value);
  else if (value && typeof value === "object") for (const nested of Object.values(value)) collectTargets(nested, targets);
  return targets;
}
for (const target of collectTargets(manifest.exports, [])) {
  if (!packedFiles.has(posix.normalize(target))) failures.push(`export target ${target} is not packed`);
}

// No Node.js built-in module reachable from the default variant of the main entry point
const importPattern = /(?:^|[\s;}])(?:import|export)\s*(?:[^'"();]*?\sfrom\s*)?["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g;
const visited = new Set();
function visit(relativePath, importer) {
  if (visited.has(relativePath)) return;
  visited.add(relativePath);
  const absolutePath = join(packageDir, relativePath);
  if (!existsSync(absolutePath)) {
    failures.push(`${importer} imports ${relativePath}, which does not exist`);
    return;
  }
  const source = readFileSync(absolutePath, "utf8");
  for (const match of source.matchAll(importPattern)) {
    const specifier = match[1] ?? match[2];
    if (specifier.startsWith(".")) {
      visit(posix.join(posix.dirname(relativePath), specifier), relativePath);
    } else {
      failures.push(`${relativePath} (reached from the main entry point) imports "${specifier}"`);
    }
  }
}
visit(posix.normalize(manifest.exports["."].default), "package.json");
console.log(`main entry point, default variant: ${[...visited].join(", ")}`);

// The glue's declarations stay private (design D7): every module that a published declaration imports has its own
// published declaration, so none of them imports the glue
for (const file of packedFiles) {
  if (file.endsWith(".d.ts")) {
    const text = readFileSync(join(packageDir, file), "utf8");
    for (const match of text.matchAll(importPattern)) {
      const specifier = match[1] ?? match[2];
      if (!specifier.startsWith(".")) continue;
      const declaration = posix.join(posix.dirname(file), specifier).replace(/\.js$/, ".d.ts");
      if (!packedFiles.has(declaration)) failures.push(`${file} imports ${specifier}, which has no packed declaration`);
    }
  }
}
if (existsSync(join(packageDir, "dist", "testing"))) failures.push("dist/testing/ exists in the release build");
if (!existsSync(join(dirname(join(packageDir, "dist", "x")), "wa_flightbox_wasm_bg.wasm"))) {
  failures.push("dist/wa_flightbox_wasm_bg.wasm is missing");
}

for (const failure of failures) console.error(`error: ${failure}`);
if (failures.length) process.exit(1);
console.log(`package checks passed: ${packedFiles.size} packed files, no runtime dependency, no test option`);
