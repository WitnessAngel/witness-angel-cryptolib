/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Cryptainer encryptor: steps 1, 2 and 3 of docs/flightbox_specifications/flightbox_encryptor_specification.md.
 *
 * States: CREATED -> STREAMING -> FINISHED, plus FAILED after any error, which only accepts destroy. A chunk or a
 * finalization requested on a FINISHED encryptor is refused with WA_STATUS_WRONG_STATE without failing it: its
 * cryptainer can still be written. */

#ifndef WA_CRYPTAINER_ENCRYPTOR_H
#define WA_CRYPTAINER_ENCRYPTOR_H

#include <stddef.h>
#include <stdint.h>

#include "wa_device_profile.h"
#include "wa_document_formats.h"
#include "wa_platform_hooks.h"
#include "wa_status_codes.h"
#include "wa_value_tree.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct wa_cryptainer_encryptor wa_cryptainer_encryptor_t;

/* Lifetimes: the options struct is only read during the creation call. The hooks struct is NOT copied: like for
 * every object of the library, it must outlive the encryptor (see wa_platform_hooks.h). */
typedef struct wa_cryptainer_encryptor_options {
    const wa_platform_hooks_t *platform_hooks;        /* not copied: must outlive the encryptor */
    /* Format of the cryptainer AND of every structure serialized into its key ciphertexts. */
    wa_document_format_t document_format;
} wa_cryptainer_encryptor_options_t;

/* Step 1, for a cryptainer holding its payload ciphertext (inline location): the whole ciphertext is kept in
 * memory and embedded in the cryptainer, which is meant for small payloads. The cryptainer base and its secrets
 * (every key ciphertext) are created here. Metadata, a map or NULL, is checked against the document tree
 * constraints and deep-copied, before any key is generated. The device profile is only read during this call.
 *
 * `*encryptor_out` is NULL on failure. When a buffer is given, it receives the NUL-terminated location of the
 * faulty metadata item (e.g. "sensors[2].name", possibly truncated), or an empty string when there is none, with
 * the conventions of wa_device_profile_load_from_cbor(). */
wa_status_t wa_cryptainer_encryptor_create_inline(const wa_device_profile_t *device_profile,
                                                  const wa_value_t *cryptainer_metadata_or_null,
                                                  const wa_cryptainer_encryptor_options_t *options,
                                                  wa_cryptainer_encryptor_t **encryptor_out,
                                                  char *error_location_buffer_or_null,
                                                  size_t error_location_buffer_size);

/* Step 1, for a cryptainer whose payload ciphertext is offloaded: the ciphertext is delivered progressively to
 * `payload_sink`, to be stored as the <cryptainer file name> + WA_OFFLOADED_PAYLOAD_SUFFIX sibling file, and the
 * cryptainer only holds the offloaded marker. Memory use is then bounded, whatever the payload size.
 *
 * The wa_output_sink_t that `payload_sink` points to is copied into the encryptor (a NULL sink, or one without a
 * write function, gives WA_STATUS_INVALID_ARGUMENT), but whatever its `sink_context` designates must outlive the
 * encryptor, until it is finalized or destroyed. Everything else is as for wa_cryptainer_encryptor_create_inline(). */
wa_status_t wa_cryptainer_encryptor_create_offloaded(const wa_device_profile_t *device_profile,
                                                     const wa_value_t *cryptainer_metadata_or_null,
                                                     const wa_cryptainer_encryptor_options_t *options,
                                                     const wa_output_sink_t *payload_sink,
                                                     wa_cryptainer_encryptor_t **encryptor_out,
                                                     char *error_location_buffer_or_null,
                                                     size_t error_location_buffer_size);

/* Step 1, for a cryptainer streamed into a flightbox file (docs/specifications/flightbox_file_format.md, builds with
 * WA-CBOR only): the label and the head (the cryptainer in STARTED state) are written to `flightbox_file_sink`,
 * which is then committed, before this call returns. Each later chunk call writes at most one chunk item, holding
 * all the ciphertext it produces (none when an AES_CBC layer keeps an incomplete block), its header first in its
 * shortest form: the bytes of the file depend on the sequence of chunk calls, not on the internal buffers, and very
 * small chunks cost a header of 1 to 9 bytes each. The finalization writes the last chunk item, if any, and the tail
 * (the FINISHED cryptainer), then commits the sink again. These are the only two commits requested. Memory use does
 * not depend on the payload size, nor on the chunk sizes: chunks are framed without a buffer of their size.
 *
 * The caller owns the file: it names it <basename> + WA_FLIGHTBOX_FILE_SUFFIX, writes it under that name followed by
 * WA_TEMPORARY_FILE_SUFFIX, and renames it once the finalization has returned (section 11.3 of that specification).
 *
 * The wa_flightbox_file_sink_t is copied into the encryptor; its `write` and `commit` callbacks are both required
 * (a NULL one gives WA_STATUS_INVALID_ARGUMENT), and whatever its `sink_context` designates must outlive the
 * encryptor. The documents are WA-CBOR, with WA-CBOR key ciphertexts: `options->document_format` must be
 * WA_DOCUMENT_FORMAT_BUILD_DEFAULT or WA_DOCUMENT_FORMAT_CBOR, WA_DOCUMENT_FORMAT_JSON giving
 * WA_STATUS_INVALID_ARGUMENT, and a build without WA-CBOR gives WA_STATUS_UNSUPPORTED_FEATURE, both before any
 * random draw. With the same randomness and chunk calls, the tail is the WA-CBOR cryptainer of an offloaded
 * encryptor, and the chunk contents, end to end, its payload ciphertext: the random draws are the same.
 *
 * Errors, besides those of wa_cryptainer_encryptor_create_inline(): WA_STATUS_INVALID_PROFILE for a head or a tail
 * that would exceed 16 MiB (before anything is written), and WA_STATUS_SINK_WRITE_FAILURE for a failed write or
 * commit of the sink, in which case no encryptor is returned. After any later failure, the encryptor writes nothing
 * more; wa_cryptainer_encryptor_destroy() writes nothing either (the file then has no tail, and wacryptolib reads
 * it as an unfinished recording). */
wa_status_t wa_cryptainer_encryptor_create_flightbox_file(const wa_device_profile_t *device_profile,
                                                          const wa_value_t *cryptainer_metadata_or_null,
                                                          const wa_cryptainer_encryptor_options_t *options,
                                                          const wa_flightbox_file_sink_t *flightbox_file_sink,
                                                          wa_cryptainer_encryptor_t **encryptor_out,
                                                          char *error_location_buffer_or_null,
                                                          size_t error_location_buffer_size);

/* Step 2: encrypt a payload chunk of any size, empty chunks included. */
wa_status_t wa_cryptainer_encryptor_encrypt_chunk(wa_cryptainer_encryptor_t *encryptor, const uint8_t *chunk,
                                                  size_t chunk_length);

/* End of step 2 (padding, flushes, tags) and step 3: the cryptainer becomes FINISHED. The payload symkeys and
 * cipher contexts are wiped and released here, whatever the outcome (and as soon as a chunk fails). A flightbox file
 * encryptor also writes its last chunk item, if any, and the tail to its sink, then commits it (a failed commit
 * gives WA_STATUS_SINK_WRITE_FAILURE, and the encryptor is then FAILED). */
wa_status_t wa_cryptainer_encryptor_finalize_cryptainer(wa_cryptainer_encryptor_t *encryptor);

/* Serialize the FINISHED cryptainer to a sink, in the document format chosen at creation. May be called several
 * times, also after a chunk or a finalization refused because the encryptor was FINISHED. For a flightbox file,
 * whose tail is already written, these are the bytes of the tail. */
wa_status_t wa_cryptainer_encryptor_write_cryptainer(const wa_cryptainer_encryptor_t *encryptor,
                                                     const wa_output_sink_t *cryptainer_sink);

/* Document format of the cryptainer, chosen at creation (WA_DOCUMENT_FORMAT_JSON or WA_DOCUMENT_FORMAT_CBOR, the
 * build default being resolved), in every state; WA_DOCUMENT_FORMAT_BUILD_DEFAULT for a NULL encryptor. */
wa_document_format_t wa_cryptainer_encryptor_get_document_format(const wa_cryptainer_encryptor_t *encryptor);

/* 1 if the encryptor was created by wa_cryptainer_encryptor_create_offloaded() or
 * wa_cryptainer_encryptor_create_flightbox_file() (whose documents carry the offloaded marker), 0 if by
 * _create_inline() or NULL, in every state. */
int wa_cryptainer_encryptor_is_offloaded(const wa_cryptainer_encryptor_t *encryptor);

/* 1 if the encryptor was created by wa_cryptainer_encryptor_create_flightbox_file(), else 0 (NULL included), in every
 * state. */
int wa_cryptainer_encryptor_is_flightbox_file(const wa_cryptainer_encryptor_t *encryptor);

/* Lowercase suffix of the cryptainer file, in every state: WA_FLIGHTBOX_FILE_SUFFIX (".flightbox") for a flightbox
 * file encryptor, else that of the document format (".crypt.json" or ".crypt.cbor", as given by
 * wa_document_format_get_cryptainer_suffix()); NULL for a NULL encryptor. A static string. */
const char *wa_cryptainer_encryptor_get_cryptainer_suffix(const wa_cryptainer_encryptor_t *encryptor);

/* Release an encryptor, wiping every secret. NULL is a no-op. */
void wa_cryptainer_encryptor_destroy(wa_cryptainer_encryptor_t *encryptor_or_null);

/* Convenience: create an inline encryptor, encrypt `payload` in one chunk, finalize the cryptainer, write it to
 * `cryptainer_sink`, and destroy the encryptor. */
wa_status_t wa_cryptainer_encrypt_payload_in_one_call(const wa_device_profile_t *device_profile,
                                                      const wa_value_t *cryptainer_metadata_or_null,
                                                      const wa_cryptainer_encryptor_options_t *options,
                                                      const uint8_t *payload, size_t payload_length,
                                                      const wa_output_sink_t *cryptainer_sink);

#ifdef __cplusplus
}
#endif

#endif /* WA_CRYPTAINER_ENCRYPTOR_H */
