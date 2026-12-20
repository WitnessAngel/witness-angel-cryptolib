// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The version and the build information of the package (capability flightbox-encryptor-api, requirement "Version
 * and build information"), the latter read from the JSON object of the WebAssembly module.
 *
 * @module
 */

import { build_information } from "./wa_flightbox_wasm.js";
import type { DocumentFormat } from "./options.js";
import { callModule, enterModule } from "./runtime.js";

/** The version of this package, the `version` of its `package.json`. */
export const FLIGHTBOX_VERSION = "0.1.0";

/** What {@link getBuildInformation} returns. */
export interface BuildInformation {
    /** The implementation, `"typescript"`. */
    readonly implementation: "typescript";
    /** The version of this package, {@link FLIGHTBOX_VERSION}. */
    readonly version: string;
    /** The version of the WebAssembly build of the Rust library that this package wraps. */
    readonly nativeLibraryVersion: string;
    /** The crypto backend of the module, `"RUSTCRYPTO"`. */
    readonly backend: string;
    /** The document formats of the module, both always. */
    readonly documentFormats: readonly DocumentFormat[];
    /** True for the test build (`dist-test/`), whose module has the deterministic generator of the test drivers. */
    readonly testSupport: boolean;
}

interface ModuleBuildInformation {
    version: string;
    backend: string;
    document_formats: DocumentFormat[];
    test_support: boolean;
}

let cached: BuildInformation | undefined;

/** The build information of the package and its module, a frozen object; the module must be initialized. */
export function getBuildInformation(): BuildInformation {
    enterModule();
    if (cached === undefined) {
        const information = JSON.parse(callModule(() => build_information())) as ModuleBuildInformation;
        cached = Object.freeze({
            implementation: "typescript",
            version: FLIGHTBOX_VERSION,
            nativeLibraryVersion: information.version,
            backend: information.backend,
            documentFormats: Object.freeze([...information.document_formats]),
            testSupport: information.test_support,
        });
    }
    return cached;
}
