// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The browser page scenarios over the release build in dist/ (design D9, task 9.3), in Chromium, Firefox and
// WebKit through Playwright, with a local static server:
// - "Strict content security policy": script-src 'self' 'wasm-unsafe-eval' succeeds; script-src 'self' fails at
//   initialization with the package's internal error, whose cause is the engine's compilation error;
// - "Wrong MIME type": the .wasm file served as application/octet-stream still initializes;
// - "Default location in a browser": both pages initialize without arguments;
// - "Bundled page": a sample page importing the package by name, built by Vite without plugins: no Node.js built-in
//   module in the bundle, the .wasm file emitted as an asset, and the page creates a cryptainer.
// Usage, from ports/bindings/typescript after the build: node tests/browser_pages/run_page_scenarios.mjs
// Exit status 0 when every scenario passes in every engine.

import { cp, mkdir, readFile, readdir, rm, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";
import { build } from "vite";

const PACKAGE_DIR = fileURLToPath(new URL("../..", import.meta.url));
const SCENARIOS_DIR = fileURLToPath(new URL(".", import.meta.url));
const WORK_DIR = join(PACKAGE_DIR, "build", "page_scenarios");
const PROFILE_NAME = "cbor_key_ciphertexts_01_single_layer_cbor";
const MIME_TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".wasm": "application/wasm", ".cbor": "application/cbor" };

async function goldenProfileBytes() {
    const cases = JSON.parse(await readFile(join(PACKAGE_DIR, "..", "golden_parity_cases", "cases.json"), "utf8"));
    const goldenCase = cases.find((candidate) => candidate.name.startsWith(`${PROFILE_NAME}/`));
    return Buffer.from(goldenCase.profile_cbor_base64, "base64");
}

/** Build the sample page with Vite, the package being installed by copy in the sample's node_modules. */
async function buildViteSample() {
    const sampleDir = join(WORK_DIR, "vite_sample");
    await rm(sampleDir, { recursive: true, force: true });
    await cp(join(SCENARIOS_DIR, "vite_sample"), sampleDir, { recursive: true });
    const installed = join(sampleDir, "node_modules", "@witnessangel", "flightbox-wasm");
    await mkdir(installed, { recursive: true });
    await cp(join(PACKAGE_DIR, "dist"), join(installed, "dist"), { recursive: true });
    await cp(join(PACKAGE_DIR, "package.json"), join(installed, "package.json"));
    const outDir = join(sampleDir, "dist");
    await build({ root: sampleDir, base: "./", configFile: false, plugins: [], logLevel: "warn", build: { outDir, emptyOutDir: true } });

    const failures = [];
    const assets = await readdir(join(outDir, "assets"));
    const wasmAssets = assets.filter((name) => name.endsWith(".wasm"));
    if (wasmAssets.length !== 1) failures.push(`${wasmAssets.length} .wasm assets emitted, 1 expected`);
    for (const name of assets.filter((asset) => asset.endsWith(".js"))) {
        const text = await readFile(join(outDir, "assets", name), "utf8");
        const builtins = text.match(/["'`]node:[a-z_/]+["'`]/g);
        if (builtins) failures.push(`${name} refers to Node.js built-in modules: ${[...new Set(builtins)].join(", ")}`);
        if (text.includes("data:application/wasm")) failures.push(`${name} inlines the .wasm file`);
    }
    const wasmSize = wasmAssets.length ? (await stat(join(outDir, "assets", wasmAssets[0]))).size : 0;
    console.log(`Vite sample built: assets ${assets.join(", ")} (.wasm ${wasmSize} bytes)`);
    return { outDir, failures };
}

function startServer(profileBytes, viteOutDir) {
    const pages = {
        "/csp_wasm_unsafe_eval.html": { csp: "script-src 'self' 'wasm-unsafe-eval'", packagePath: "/package" },
        "/csp_without_wasm_unsafe_eval.html": { csp: "script-src 'self'", packagePath: "/package" },
        "/wrong_mime_type.html": { csp: null, packagePath: "/octet-stream/package" },
    };
    const server = createServer(async (request, response) => {
        try {
            const url = new URL(request.url, "http://localhost");
            const send = (status, type, body, headers = {}) => {
                response.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store", ...headers });
                response.end(body);
            };
            if (url.pathname.endsWith("/profile.cbor")) return send(200, MIME_TYPES[".cbor"], profileBytes);
            const page = pages[url.pathname];
            if (page) {
                const html = `<!doctype html><html><head><meta charset="utf-8"><script type="module" src="/page.js?package=${encodeURIComponent(page.packagePath)}"></script></head><body></body></html>`;
                return send(200, MIME_TYPES[".html"], html, page.csp ? { "Content-Security-Policy": page.csp } : {});
            }
            let root;
            let relative;
            let wasmType = MIME_TYPES[".wasm"];
            if (url.pathname === "/page.js") {
                root = SCENARIOS_DIR;
                relative = "page.js";
            } else if (url.pathname.startsWith("/package/dist/")) {
                root = join(PACKAGE_DIR, "dist");
                relative = url.pathname.slice("/package/dist/".length);
            } else if (url.pathname.startsWith("/octet-stream/package/dist/")) {
                root = join(PACKAGE_DIR, "dist");
                relative = url.pathname.slice("/octet-stream/package/dist/".length);
                wasmType = "application/octet-stream";
            } else if (url.pathname.startsWith("/vite/")) {
                root = viteOutDir;
                relative = url.pathname.slice("/vite/".length) || "index.html";
            } else {
                return send(404, "text/plain", "not found");
            }
            const filePath = normalize(join(root, decodeURIComponent(relative)));
            if (!filePath.startsWith(resolve(root) + sep)) return send(403, "text/plain", "forbidden");
            const extension = extname(filePath);
            const body = await readFile(filePath);
            return send(200, extension === ".wasm" ? wasmType : (MIME_TYPES[extension] ?? "application/octet-stream"), body);
        } catch (error) {
            response.writeHead(error?.code === "ENOENT" ? 404 : 500, { "Content-Type": "text/plain" });
            response.end(String(error));
        }
    });
    return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

async function openScenario(context, url) {
    const page = await context.newPage();
    const consoleMessages = [];
    page.on("console", (message) => consoleMessages.push(`${message.type()}: ${message.text()}`));
    page.on("pageerror", (error) => consoleMessages.push(`page error: ${error}`));
    page.on("requestfailed", (request) => consoleMessages.push(`request failed: ${request.url()} ${request.failure()?.errorText}`));
    let result;
    try {
        await page.goto(url);
        await page.waitForFunction(() => window.scenarioResult !== undefined, null, { timeout: 30_000 });
        result = await page.evaluate(() => window.scenarioResult);
    } catch (error) {
        result = { ok: false, message: `no result: ${error.message.split("\n")[0]}` };
    }
    await page.close();
    return { result, consoleMessages };
}

const EXPECTATIONS = {
    "/csp_wasm_unsafe_eval.html": (result) => result.ok === true,
    "/csp_without_wasm_unsafe_eval.html": (result) =>
        result.ok === false && result.isFlightboxError === true && result.kind === "INTERNAL_ERROR" && result.causeName === "CompileError",
    "/wrong_mime_type.html": (result) => result.ok === true,
    "/vite/index.html": (result) => result.ok === true,
};

async function main() {
    await mkdir(WORK_DIR, { recursive: true });
    const vite = await buildViteSample();
    const server = await startServer(await goldenProfileBytes(), vite.outDir);
    const origin = `http://127.0.0.1:${server.address().port}`;
    const failures = vite.failures.map((failure) => `Vite sample: ${failure}`);
    try {
        for (const browserType of [chromium, firefox, webkit]) {
            const browser = await browserType.launch({ headless: true });
            try {
                const context = await browser.newContext();
                for (const [path, expectation] of Object.entries(EXPECTATIONS)) {
                    const { result, consoleMessages } = await openScenario(context, origin + path);
                    const passed = expectation(result);
                    console.log(`${passed ? "PASS" : "FAIL"} ${browserType.name()} ${path}: ${JSON.stringify(result)}`);
                    if (!passed) {
                        failures.push(`${browserType.name()} ${path}: ${JSON.stringify(result)}`);
                        for (const message of consoleMessages) console.log(`    console ${message}`);
                    }
                }
                await context.close();
            } finally {
                await browser.close();
            }
        }
    } finally {
        server.close();
    }
    for (const failure of failures) console.error(`error: ${failure}`);
    if (failures.length) process.exit(1);
    console.log("every page scenario passed in Chromium, Firefox and WebKit");
}

await main();
