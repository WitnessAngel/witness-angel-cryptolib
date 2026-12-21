/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Document formats of cryptainers, and of the structures serialized then encrypted into their key ciphertexts. */

#ifndef WA_DOCUMENT_FORMATS_H
#define WA_DOCUMENT_FORMATS_H

#include "wa_flightbox_config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum wa_document_format {
    WA_DOCUMENT_FORMAT_BUILD_DEFAULT = 0,  /* the only enabled format, or Extended JSON when both are enabled */
    WA_DOCUMENT_FORMAT_JSON = 1,           /* relaxed Extended JSON, ASCII-only, sorted keys */
    WA_DOCUMENT_FORMAT_CBOR = 2            /* WA-CBOR, core deterministic encoding */
} wa_document_format_t;

/* Suffix of the file holding the payload ciphertext of an offloaded cryptainer: <cryptainer file name> + suffix. */
#define WA_OFFLOADED_PAYLOAD_SUFFIX ".payload"

/* Suffix of a flightbox file (a cryptainer and its payload ciphertext in one append-only CBOR sequence, written by
 * wa_cryptainer_encryptor_create_flightbox_file()), appended to the basename of the recording: "video.mp4" gives
 * "video.mp4.flightbox". */
#define WA_FLIGHTBOX_FILE_SUFFIX ".flightbox"

/* Suffix of a flightbox file being written: it is written as <flightbox file name> + this suffix, then renamed to its
 * final name once its tail is committed (section 5.1 of docs/specifications/flightbox_file_format.md). */
#define WA_TEMPORARY_FILE_SUFFIX "~"

/* Lowercase cryptainer file suffix of a format: ".crypt.json" or ".crypt.cbor" (the build default being resolved
 * first), or NULL for an unknown or disabled format. Cryptainer files are named <basename> + suffix, and offloaded
 * payloads <cryptainer file name> + WA_OFFLOADED_PAYLOAD_SUFFIX. */
const char *wa_document_format_get_cryptainer_suffix(wa_document_format_t document_format);

/* 1 if the format (the build default being resolved first) is compiled in, else 0. */
int wa_document_format_is_enabled(wa_document_format_t document_format);

#ifdef __cplusplus
}
#endif

#endif /* WA_DOCUMENT_FORMATS_H */
