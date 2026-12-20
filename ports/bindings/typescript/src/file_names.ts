// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Cryptainer file names (sections 7.3 and 9 of the encryptor specification), with no file system access: usable in
 * every runtime, and before the module is initialized.
 *
 * @module
 */

import type { CryptainerSuffix } from "./api.js";
import { invalidArgument } from "./errors.js";
import type { DocumentFormat } from "./options.js";

const CRYPTAINER_SUFFIX_PATTERN = /\.crypt(?:\.json|\.cbor)?$/i;

const CRYPTAINER_SUFFIXES: Readonly<Record<DocumentFormat, CryptainerSuffix>> = Object.freeze({
    json: ".crypt.json",
    cbor: ".crypt.cbor",
});

/** The basename without its trailing cryptainer suffix (`.crypt`, `.crypt.json` or `.crypt.cbor`), in any letter case. */
export function normalizeCryptainerBasename(basename: string): string {
    if (typeof basename !== "string") {
        throw invalidArgument("basename", "a file name is expected");
    }
    return basename.replace(CRYPTAINER_SUFFIX_PATTERN, "");
}

/** The cryptainer file name of a basename, normalized, for a document format: `clip` and `"cbor"` give `clip.crypt.cbor`. */
export function cryptainerFileName(basename: string, documentFormat: DocumentFormat): string {
    const suffix = Object.hasOwn(CRYPTAINER_SUFFIXES, documentFormat) ? CRYPTAINER_SUFFIXES[documentFormat] : undefined;
    if (suffix === undefined) {
        throw invalidArgument("documentFormat", 'one of "json", "cbor" is expected');
    }
    return normalizeCryptainerBasename(basename) + suffix;
}
