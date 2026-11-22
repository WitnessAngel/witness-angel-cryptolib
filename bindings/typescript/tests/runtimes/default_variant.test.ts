// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Under Deno and Bun (task 9.2): which variant of the main entry point the `node` condition selects, and the
// default variant's initialization by fetching its file: URL, in a fresh process.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { goldenProfile, SINGLE_LAYER_PROFILE } from "../shared/helpers.ts";

const isDeno = "Deno" in globalThis;

describe(`the entry points under ${isDeno ? "Deno" : "Bun"}`, () => {
    it("select the Node.js loader through the node condition", () => {
        expect(import.meta.resolve("#flightbox-test-build").endsWith("/dist-test/index.node.js")).toBe(true);
    });

    it("let the default variant fetch its file: URL", () => {
        const directory = mkdtempSync(join(tmpdir(), "wa-flightbox-variant-"));
        try {
            const profilePath = join(directory, "profile.cbor");
            writeFileSync(profilePath, goldenProfile(SINGLE_LAYER_PROFILE));
            const probe = fileURLToPath(new URL("./default_variant_probe.mjs", import.meta.url));
            const runtimeArguments = isDeno ? ["run", "--no-config", "--allow-read", probe, profilePath] : [probe, profilePath];
            const output = execFileSync(process.execPath, runtimeArguments, { encoding: "utf8" });
            expect(JSON.parse(output.trim()).length).toBeGreaterThan(1000);
        } finally {
            rmSync(directory, { recursive: true, force: true });
        }
    });
});
