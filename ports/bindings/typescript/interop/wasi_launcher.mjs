// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Runs a wasm32-wasip1 build of a Rust host tool under node:wasi (design D11), for the interoperability suite only:
// never shipped. The tool's .wasm file lies beside its launcher, under the same name.
//
// The tool sees the host file system through preopened directories, and its relative paths through "." mapped to
// the current directory. "/" is never preopened, since wasi-libc would then resolve relative paths against it instead
// of ".". On POSIX, the top-level directory of each argument that is an absolute path, or "@" followed by one (the
// driver's file arguments), is preopened to itself (for example "/tmp"), the paths needing no change. On Windows, each
// drive is preopened as "/<letter>" (for example "/p" to "P:\"), and the arguments that are absolute drive paths,
// or "@" followed by one, are rewritten into that form, with forward slashes.
// The tool's exit code becomes the launcher's.

import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const WINDOWS_DRIVE_PATH = /^([A-Za-z]):[\\/]/;

/** The argument as the tool sees it, and the drive it needs on Windows (null when none). */
function translateArgument(argument) {
    if (process.platform !== "win32") return { argument, drive: null };
    const prefix = argument.startsWith("@") ? "@" : "";
    const path = argument.slice(prefix.length);
    const match = WINDOWS_DRIVE_PATH.exec(path);
    if (!match) return { argument, drive: null };
    const drive = match[1].toLowerCase();
    return { argument: `${prefix}/${drive}/${path.slice(3).replaceAll("\\", "/")}`, drive };
}

export async function runWasiTool(wasmUrl, toolName) {
    const preopens = { ".": process.cwd() };
    const args = [toolName];
    if (process.platform === "win32") {
        const drives = new Set([process.cwd()[0].toLowerCase()]);
        for (const original of process.argv.slice(2)) {
            const { argument, drive } = translateArgument(original);
            args.push(argument);
            if (drive) drives.add(drive);
        }
        for (const drive of drives) preopens[`/${drive}`] = `${drive.toUpperCase()}:\\`;
    } else {
        args.push(...process.argv.slice(2));
        for (const original of args.slice(1)) {
            const path = original.startsWith("@") ? original.slice(1) : original;
            const top = /^\/[^/]+/.exec(path);
            if (top) preopens[top[0]] = top[0];
        }
    }
    const wasi = new WASI({ version: "preview1", args, env: process.env, preopens, returnOnExit: true });
    const module = await WebAssembly.compile(await readFile(wasmUrl));
    const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
    process.exitCode = wasi.start(instance);
}
