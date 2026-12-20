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

/* Step 2: encrypt a payload chunk of any size, empty chunks included. */
wa_status_t wa_cryptainer_encryptor_encrypt_chunk(wa_cryptainer_encryptor_t *encryptor, const uint8_t *chunk,
                                                  size_t chunk_length);

/* End of step 2 (padding, flushes, tags) and step 3: the cryptainer becomes FINISHED. The payload symkeys and
 * cipher contexts are wiped and released here, whatever the outcome (and as soon as a chunk fails). */
wa_status_t wa_cryptainer_encryptor_finalize_cryptainer(wa_cryptainer_encryptor_t *encryptor);

/* Serialize the FINISHED cryptainer to a sink, in the document format chosen at creation. May be called several
 * times, also after a chunk or a finalization refused because the encryptor was FINISHED. */
wa_status_t wa_cryptainer_encryptor_write_cryptainer(const wa_cryptainer_encryptor_t *encryptor,
                                                     const wa_output_sink_t *cryptainer_sink);

/* Document format of the cryptainer, chosen at creation (WA_DOCUMENT_FORMAT_JSON or WA_DOCUMENT_FORMAT_CBOR, the
 * build default being resolved), in every state; WA_DOCUMENT_FORMAT_BUILD_DEFAULT for a NULL encryptor. */
wa_document_format_t wa_cryptainer_encryptor_get_document_format(const wa_cryptainer_encryptor_t *encryptor);

/* 1 if the encryptor was created by wa_cryptainer_encryptor_create_offloaded(), 0 if by _create_inline() or NULL, in
 * every state. */
int wa_cryptainer_encryptor_is_offloaded(const wa_cryptainer_encryptor_t *encryptor);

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
