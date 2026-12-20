/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Public API and lifecycle of the cryptainer encryptor (design D11): steps 1 (creation), 2 (chunks) and 3
 * (finalization) of the encryptor specification, then serialization in the document format chosen at creation. */

#include "wa_flightbox/wa_cryptainer_encryptor.h"

#include <string.h>

#include "core/wa_cryptainer_base_generation.h"
#include "core/wa_cryptainer_finalization.h"
#include "core/wa_error_location_path.h"
#include "core/wa_payload_encryption_pipeline.h"
#include "core/wa_platform_hooks_calls.h"
#include "encoding/wa_document_serialization.h"
#include "encoding/wa_document_tree_constraints.h"
#include "encoding/wa_growable_byte_buffer.h"

typedef enum wa_cryptainer_encryptor_state {
    WA_CRYPTAINER_ENCRYPTOR_STATE_CREATED = 1,
    WA_CRYPTAINER_ENCRYPTOR_STATE_STREAMING,
    WA_CRYPTAINER_ENCRYPTOR_STATE_FINISHED,
    WA_CRYPTAINER_ENCRYPTOR_STATE_FAILED
} wa_cryptainer_encryptor_state_t;

struct wa_cryptainer_encryptor {
    const wa_platform_hooks_t *platform_hooks;
    wa_cryptainer_encryptor_state_t state;
    wa_document_format_t resolved_format;
    int is_offloaded;                               /* Else inline */
    wa_cryptainer_base_t base;                      /* Cryptainer tree and payload symkeys */
    wa_payload_encryption_pipeline_t pipeline;
    wa_growable_byte_buffer_t inline_ciphertext;    /* Inline encryptors only */
    /* Where the pipeline writes: a sink appending to inline_ciphertext, or a copy of the caller's offloaded sink (so
     * that the caller's wa_output_sink_t and options need not outlive the creation call) */
    wa_output_sink_t payload_ciphertext_sink;
};

/* Wipe and release what was only needed to encrypt the payload: the cipher contexts and scratch buffers of the
 * pipeline, and the payload symkeys (a second call is a no-op) */
static void wa_release_payload_encryption_secrets(wa_cryptainer_encryptor_t *encryptor)
{
    wa_payload_encryption_pipeline_release(&encryptor->pipeline);
    wa_cryptainer_base_release_payload_symkeys(&encryptor->base);
}

/* Enter the FAILED state, which only accepts destroy: its payload secrets are of no use anymore */
static void wa_fail_encryptor(wa_cryptainer_encryptor_t *encryptor)
{
    wa_release_payload_encryption_secrets(encryptor);
    encryptor->state = WA_CRYPTAINER_ENCRYPTOR_STATE_FAILED;
}

/* Metadata goes at depth 2 of cryptainers and key structs: one level less than the CBOR nesting limit. On failure,
 * the path names the faulty item, relative to the metadata root ("sensors[2]"), as in the Go encryptor; a root that is
 * not a map has no location. */
static wa_status_t wa_check_cryptainer_metadata(const wa_value_t *cryptainer_metadata_or_null,
                                                wa_error_location_path_t *error_location_path)
{
    if (cryptainer_metadata_or_null == NULL) {
        return WA_STATUS_OK;
    }
    if (wa_value_get_type(cryptainer_metadata_or_null) != WA_VALUE_TYPE_MAP) {
        return WA_STATUS_INVALID_PROFILE;
    }
    return wa_document_tree_check_constraints_located(cryptainer_metadata_or_null,
                                                      (size_t)WA_MAX_CBOR_NESTING_DEPTH - 1u, error_location_path);
}

static wa_status_t wa_check_options(const wa_cryptainer_encryptor_options_t *options,
                                    wa_document_format_t *resolved_format_out)
{
    if (options == NULL || !wa_platform_hooks_are_usable(options->platform_hooks)) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    return wa_document_format_resolve(options->document_format, resolved_format_out);
}

/* Both creation calls: an inline encryptor when `payload_sink_or_null` is NULL, else an offloaded one */
static wa_status_t wa_create_encryptor(const wa_device_profile_t *device_profile,
                                       const wa_value_t *cryptainer_metadata_or_null,
                                       const wa_cryptainer_encryptor_options_t *options,
                                       const wa_output_sink_t *payload_sink_or_null,
                                       wa_cryptainer_encryptor_t **encryptor_out,
                                       wa_error_location_path_t *error_location_path)
{
    wa_cryptainer_encryptor_t *encryptor;
    wa_document_format_t resolved_format = WA_DOCUMENT_FORMAT_BUILD_DEFAULT;
    wa_status_t status;

    if (device_profile == NULL) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    WA_RETURN_IF_ERROR(wa_check_options(options, &resolved_format));
    /* Before any key generation */
    WA_RETURN_IF_ERROR(wa_check_cryptainer_metadata(cryptainer_metadata_or_null, error_location_path));

    encryptor = (wa_cryptainer_encryptor_t *)wa_allocate_memory(options->platform_hooks, sizeof(*encryptor));
    if (encryptor == NULL) {
        return WA_STATUS_OUT_OF_MEMORY;
    }
    memset(encryptor, 0, sizeof(*encryptor));
    encryptor->platform_hooks = options->platform_hooks;
    encryptor->state = WA_CRYPTAINER_ENCRYPTOR_STATE_CREATED;
    encryptor->resolved_format = resolved_format;
    encryptor->is_offloaded = payload_sink_or_null != NULL;
    wa_growable_byte_buffer_initialize(&encryptor->inline_ciphertext, options->platform_hooks, 0);
    encryptor->payload_ciphertext_sink = payload_sink_or_null == NULL
                                             ? wa_growable_byte_buffer_get_sink(&encryptor->inline_ciphertext)
                                             : *payload_sink_or_null;

    status = wa_cryptainer_base_generate(options->platform_hooks, device_profile, cryptainer_metadata_or_null,
                                         resolved_format, encryptor->is_offloaded, &encryptor->base);
    if (status == WA_STATUS_OK) {
        status = wa_payload_encryption_pipeline_start(options->platform_hooks, encryptor->base.payload_symkeys,
                                                      encryptor->base.payload_layer_count,
                                                      &encryptor->payload_ciphertext_sink, &encryptor->pipeline);
    }
    if (status != WA_STATUS_OK) {
        wa_cryptainer_encryptor_destroy(encryptor);
        return status;
    }
    *encryptor_out = encryptor;
    return WA_STATUS_OK;
}

wa_status_t wa_cryptainer_encryptor_create_inline(const wa_device_profile_t *device_profile,
                                                  const wa_value_t *cryptainer_metadata_or_null,
                                                  const wa_cryptainer_encryptor_options_t *options,
                                                  wa_cryptainer_encryptor_t **encryptor_out,
                                                  char *error_location_buffer_or_null,
                                                  size_t error_location_buffer_size)
{
    wa_error_location_path_t error_location_path;
    wa_status_t status = WA_STATUS_INVALID_ARGUMENT;
    wa_error_location_path_initialize(&error_location_path);
    if (encryptor_out != NULL) {
        *encryptor_out = NULL;
        status = wa_create_encryptor(device_profile, cryptainer_metadata_or_null, options, NULL, encryptor_out,
                                     &error_location_path);
    }
    wa_error_location_path_copy_to_buffer(&error_location_path, error_location_buffer_or_null,
                                          error_location_buffer_size);
    return status;
}

wa_status_t wa_cryptainer_encryptor_create_offloaded(const wa_device_profile_t *device_profile,
                                                     const wa_value_t *cryptainer_metadata_or_null,
                                                     const wa_cryptainer_encryptor_options_t *options,
                                                     const wa_output_sink_t *payload_sink,
                                                     wa_cryptainer_encryptor_t **encryptor_out,
                                                     char *error_location_buffer_or_null,
                                                     size_t error_location_buffer_size)
{
    wa_error_location_path_t error_location_path;
    wa_status_t status = WA_STATUS_INVALID_ARGUMENT;
    wa_error_location_path_initialize(&error_location_path);
    if (encryptor_out != NULL) {
        *encryptor_out = NULL;
        if (payload_sink != NULL && payload_sink->write != NULL) {
            status = wa_create_encryptor(device_profile, cryptainer_metadata_or_null, options, payload_sink,
                                         encryptor_out, &error_location_path);
        }
    }
    wa_error_location_path_copy_to_buffer(&error_location_path, error_location_buffer_or_null,
                                          error_location_buffer_size);
    return status;
}

wa_status_t wa_cryptainer_encryptor_encrypt_chunk(wa_cryptainer_encryptor_t *encryptor, const uint8_t *chunk,
                                                  size_t chunk_length)
{
    wa_status_t status;
    if (encryptor == NULL) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    if (encryptor->state != WA_CRYPTAINER_ENCRYPTOR_STATE_CREATED &&
        encryptor->state != WA_CRYPTAINER_ENCRYPTOR_STATE_STREAMING) {
        /* A FINISHED encryptor stays so: its cryptainer is complete, and can still be written */
        return WA_STATUS_WRONG_STATE;
    }
    if (chunk == NULL && chunk_length > 0) {
        wa_fail_encryptor(encryptor);
        return WA_STATUS_INVALID_ARGUMENT;
    }
    status = wa_payload_encryption_pipeline_encrypt_chunk(&encryptor->pipeline, chunk, chunk_length);
    if (status != WA_STATUS_OK) {
        wa_fail_encryptor(encryptor);
        return status;
    }
    encryptor->state = WA_CRYPTAINER_ENCRYPTOR_STATE_STREAMING;
    return WA_STATUS_OK;
}

wa_status_t wa_cryptainer_encryptor_finalize_cryptainer(wa_cryptainer_encryptor_t *encryptor)
{
    wa_status_t status;
    if (encryptor == NULL) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    if (encryptor->state != WA_CRYPTAINER_ENCRYPTOR_STATE_CREATED &&
        encryptor->state != WA_CRYPTAINER_ENCRYPTOR_STATE_STREAMING) {
        /* A FINISHED encryptor stays so: its cryptainer is complete, and can still be written */
        return WA_STATUS_WRONG_STATE;
    }
    status = wa_payload_encryption_pipeline_finalize(&encryptor->pipeline);
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_add_authentication_data(
            &encryptor->base, &encryptor->pipeline,
            encryptor->is_offloaded ? NULL : &encryptor->inline_ciphertext);
    }
    /* The cipher contexts, the scratch buffers and the payload symkeys are not needed anymore, whatever the outcome:
     * they are wiped now rather than when the encryptor is destroyed (section 11.1, rule 12) */
    wa_release_payload_encryption_secrets(encryptor);
    encryptor->state =
        status == WA_STATUS_OK ? WA_CRYPTAINER_ENCRYPTOR_STATE_FINISHED : WA_CRYPTAINER_ENCRYPTOR_STATE_FAILED;
    return status;
}

wa_status_t wa_cryptainer_encryptor_write_cryptainer(const wa_cryptainer_encryptor_t *encryptor,
                                                     const wa_output_sink_t *cryptainer_sink)
{
    if (encryptor == NULL || cryptainer_sink == NULL || cryptainer_sink->write == NULL) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    if (encryptor->state != WA_CRYPTAINER_ENCRYPTOR_STATE_FINISHED) {
        return WA_STATUS_WRONG_STATE; /* The encryptor is const: its state is left unchanged */
    }
    return wa_document_serialize_to_sink(encryptor->base.cryptainer, encryptor->resolved_format, cryptainer_sink);
}

wa_document_format_t wa_cryptainer_encryptor_get_document_format(const wa_cryptainer_encryptor_t *encryptor)
{
    return encryptor == NULL ? WA_DOCUMENT_FORMAT_BUILD_DEFAULT : encryptor->resolved_format;
}

int wa_cryptainer_encryptor_is_offloaded(const wa_cryptainer_encryptor_t *encryptor)
{
    return encryptor != NULL && encryptor->is_offloaded;
}

void wa_cryptainer_encryptor_destroy(wa_cryptainer_encryptor_t *encryptor_or_null)
{
    const wa_platform_hooks_t *platform_hooks;
    if (encryptor_or_null == NULL) {
        return;
    }
    platform_hooks = encryptor_or_null->platform_hooks;
    wa_payload_encryption_pipeline_release(&encryptor_or_null->pipeline);
    wa_growable_byte_buffer_release(&encryptor_or_null->inline_ciphertext);
    wa_cryptainer_base_release(&encryptor_or_null->base);
    wa_release_secret_memory(platform_hooks, encryptor_or_null, sizeof(*encryptor_or_null));
}

wa_status_t wa_cryptainer_encrypt_payload_in_one_call(const wa_device_profile_t *device_profile,
                                                      const wa_value_t *cryptainer_metadata_or_null,
                                                      const wa_cryptainer_encryptor_options_t *options,
                                                      const uint8_t *payload, size_t payload_length,
                                                      const wa_output_sink_t *cryptainer_sink)
{
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_status_t status;
    /* Argument errors before any key generation */
    if (cryptainer_sink == NULL || cryptainer_sink->write == NULL || (payload == NULL && payload_length > 0)) {
        return WA_STATUS_INVALID_ARGUMENT;
    }
    status = wa_cryptainer_encryptor_create_inline(device_profile, cryptainer_metadata_or_null, options, &encryptor,
                                                   NULL, 0);
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload, payload_length);
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_write_cryptainer(encryptor, cryptainer_sink);
    }
    wa_cryptainer_encryptor_destroy(encryptor);
    return status;
}
