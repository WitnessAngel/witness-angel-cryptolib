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
import { FLIGHTBOX_FILE_SUFFIX } from "./runtime.js";

const CRYPTAINER_SUFFIX_PATTERN = /(?:\.crypt(?:\.json|\.cbor)?|\.flightbox)$/i;

const CRYPTAINER_SUFFIXES: Readonly<Record<DocumentFormat, CryptainerSuffix>> = Object.freeze({
    json: ".crypt.json",
    cbor: ".crypt.cbor",
});

/**
 * The basename without its trailing cryptainer suffix (`.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox`), in
 * any letter case: `Clip.FlightBox` gives `Clip`. Only one suffix is removed.
 */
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

/**
 * The flightbox file name of a basename, normalized: `clip`, `clip.crypt` and `clip.FLIGHTBOX` all give
 * `clip.flightbox`. The file is written as this name followed by `TEMPORARY_FILE_SUFFIX` (`~`) until it is complete.
 */
export function flightboxFileName(basename: string): string {
    return normalizeCryptainerBasename(basename) + FLIGHTBOX_FILE_SUFFIX;
}
