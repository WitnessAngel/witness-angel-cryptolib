// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The Vitest projects of the TypeScript tests (design D9), all over the test build in dist-test/:
// - node: tests/shared (runtime-neutral), tests/isolated (one realm per file: termination, initialization) and
//   tests/node (files, outputs for wacryptolib, the node condition); tests/node_using only where `using` parses;
// - node-large-payload: the 4 GiB + 17 bytes test, run by the build script with WA_RUN_LARGE_PAYLOAD_TESTS=1;
// - chromium, firefox, webkit: tests/shared, tests/isolated and tests/browser in Vitest browser mode (Playwright);
// - node-throughput, and chromium-throughput, firefox-throughput, webkit-throughput: tests/throughput (task 7.3),
//   run by the build script with WA_MEASURE_THROUGHPUT=1.

import { fileURLToPath } from "node:url";
import { playwright } from "@vitest/browser-playwright";
import { defineConfig } from "vitest/config";

const repositoryRoot = fileURLToPath(new URL("../../..", import.meta.url));
const nodeMajorVersion = Number(process.versions.node.split(".")[0]);
const browserInstances = (suffix: string) =>
    (["chromium", "firefox", "webkit"] as const).map((browser) => ({ browser, name: browser + suffix }));
const browserIncludes = ["tests/shared/**/*.test.ts", "tests/isolated/**/*.test.ts", "tests/browser/**/*.test.ts"];

export default defineConfig({
    server: {
        // The fixtures of the repository: cases.json and the device profile samples
        fs: { allow: [repositoryRoot] },
    },
    test: {
        testTimeout: 600_000,
        hookTimeout: 120_000,
        projects: [
            {
                extends: true,
                test: {
                    name: "node",
                    environment: "node",
                    include: [
                        "tests/shared/**/*.test.ts",
                        "tests/isolated/**/*.test.ts",
                        "tests/node/**/*.test.ts",
                        // `using` declarations parse from Node.js 24
                        ...(nodeMajorVersion >= 24 ? ["tests/node_using/**/*.test.ts"] : []),
                    ],
                },
            },
            {
                extends: true,
                test: {
                    name: "node-large-payload",
                    environment: "node",
                    include: ["tests/node_large/**/*.test.ts"],
                    testTimeout: 7_200_000,
                },
            },
            {
                extends: true,
                test: {
                    name: "browsers",
                    include: browserIncludes,
                    browser: {
                        enabled: true,
                        headless: true,
                        provider: playwright(),
                        screenshotFailures: false,
                        instances: browserInstances(""),
                    },
                },
            },
            {
                extends: true,
                test: {
                    name: "node-throughput",
                    environment: "node",
                    include: ["tests/throughput/**/*.test.ts"],
                },
            },
            {
                extends: true,
                test: {
                    name: "browsers-throughput",
                    include: ["tests/throughput/**/*.test.ts"],
                    browser: {
                        enabled: true,
                        headless: true,
                        provider: playwright(),
                        screenshotFailures: false,
                        instances: browserInstances("-throughput"),
                    },
                },
            },
        ],
    },
});
