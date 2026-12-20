// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The release package as a dependency in node_modules (spec "Default location in Node.js"): the `node` condition
// selects the loader reading the file from the package directory, with no network access; and the test build's
// `node` condition in this runtime.

import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));

const CONSUMER = `
import { readFile } from "node:fs/promises";
globalThis.fetch = () => { throw new Error("fetch called"); };
const { DeviceProfile, encryptPayloadInOneCall, initFlightbox } = await import("@witnessangel/flightbox-wasm");
await initFlightbox();
const profile = DeviceProfile.load(new Uint8Array(await readFile(process.argv[2])));
const cryptainer = encryptPayloadInOneCall(profile, new Uint8Array(1000), undefined, { documentFormat: "cbor" });
console.log(JSON.stringify({ length: cryptainer.length, resolved: import.meta.resolve("@witnessangel/flightbox-wasm") }));
`;

describe("the release package in node_modules", () => {
    it("reads its module from the package directory, without fetch", async () => {
        const { goldenProfile, SINGLE_LAYER_PROFILE } = await import("../shared/helpers.ts");
        const consumerDir = await mkdtemp(join(tmpdir(), "wa-flightbox-consumer-"));
        try {
            const installed = join(consumerDir, "node_modules", "@witnessangel", "flightbox-wasm");
            await mkdir(installed, { recursive: true });
            await cp(join(PACKAGE_DIR, "dist"), join(installed, "dist"), { recursive: true });
            await cp(join(PACKAGE_DIR, "package.json"), join(installed, "package.json"));
            await writeFile(join(consumerDir, "consumer.mjs"), CONSUMER);
            const profilePath = join(consumerDir, "profile.cbor");
            await writeFile(profilePath, goldenProfile(SINGLE_LAYER_PROFILE));
            const { stdout } = await promisify(execFile)(process.execPath, ["consumer.mjs", profilePath], { cwd: consumerDir });
            const output = JSON.parse(stdout) as { length: number; resolved: string };
            expect(output.length).toBeGreaterThan(1000);
            expect(output.resolved.endsWith("/dist/index.node.js")).toBe(true);
        } finally {
            await rm(consumerDir, { recursive: true, force: true });
        }
    });

    it("resolves the test build through its node condition here", () => {
        expect(import.meta.resolve("#flightbox-test-build").endsWith("/dist-test/index.node.js")).toBe(true);
    });
});
