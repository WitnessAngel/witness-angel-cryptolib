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

const UNPAIRED_SURROGATE_PATTERN = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * The basename in Unicode NFC (CLI specification section 2.5), without its trailing cryptainer suffix (`.crypt`,
 * `.crypt.json`, `.crypt.cbor` or `.flightbox`), in any letter case: `Clip.FlightBox` gives `Clip`. Only one suffix
 * is removed. "e" followed by U+0301 becomes U+00E9, so that a name has the same bytes whatever the system which
 * typed it (NFC, not NFKC: compatibility characters such as U+FB01 are kept). A basename holding an unpaired
 * surrogate is not converted, never partially.
 */
export function normalizeCryptainerBasename(basename: string): string {
    if (typeof basename !== "string") {
        throw invalidArgument("basename", "a file name is expected");
    }
    const name = UNPAIRED_SURROGATE_PATTERN.test(basename) ? basename : basename.normalize("NFC");
    return name.replace(CRYPTAINER_SUFFIX_PATTERN, "");
}

/** The cryptainer file name of a basename, normalized, for a document format: `clip` and `"cbor"` give `clip.crypt.cbor`. */
export function cryptainerFileName(basename: string, documentFormat: DocumentFormat): string {
    const suffix = Object.hasOwn(CRYPTAINER_SUFFIXES, documentFormat) ? CRYPTAINER_SUFFIXES[documentFormat] : undefined;
    if (suffix === undefined) {
        throw invalidArgument("documentFormat", 'one of "json", "cbor" is expected');
    }
    return fileNameOfStem(normalizeCryptainerBasename(basename), documentFormat);
}

/**
 * The flightbox file name of a basename, normalized: `clip`, `clip.crypt` and `clip.FLIGHTBOX` all give
 * `clip.flightbox`. The file is written as this name followed by `TEMPORARY_FILE_SUFFIX` (`~`) until it is complete.
 */
export function flightboxFileName(basename: string): string {
    return fileNameOfStem(normalizeCryptainerBasename(basename), "flightboxFile");
}

/**
 * @internal The file name of `stem`, a basename already normalized by {@link normalizeCryptainerBasename}, for a
 * document format (checked by the caller) or for the flightbox file layout: the suffix is appended, and nothing is
 * removed, so that a stem still ending in a typed suffix keeps it (`clip.crypt` gives `clip.crypt.crypt.json`), as
 * the helper of the `./node` entry point, which checks the stem it names, needs (review finding TS-PAR-1).
 */
export function fileNameOfStem(stem: string, documentFormat: DocumentFormat | "flightboxFile"): string {
    return stem + (documentFormat === "flightboxFile" ? FLIGHTBOX_FILE_SUFFIX : CRYPTAINER_SUFFIXES[documentFormat]);
}
