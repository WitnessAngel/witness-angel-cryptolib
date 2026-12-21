/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* libFuzzer target of the framing of flightbox files (section 11.1 of docs/specifications/flightbox_file_format.md,
 * task 3.4 of the OpenSpec change generalize-flightbox-file-format), in builds with WA-CBOR.
 *
 * The input picks one or two payload cipher layers (AES_CBC, AES_EAX, CHACHA20_POLY1305), a sequence of chunk lengths
 * (0 to 8191 bytes) and, optionally, the index of a destination event that fails. Input layout:
 *   byte 0: layer combination (modulo 12: three single layers, then the nine pairs);
 *   byte 1: failing event index + 1 (0: no failure);
 *   then two bytes (big-endian, modulo 8192) per chunk call, at most 64 calls.
 *
 * Besides memory errors (ASan/UBSan), it aborts when:
 * - without a failure: the file is not the label, the head, one chunk item per call that outputs ciphertext (shortest
 *   header, never empty, holding all the output of the call) and the tail; or the chunks are not the ciphertext of
 *   the offloaded WA-CBOR encryption of the same chunks and seed, or the tail its cryptainer; or the commits are not
 *   exactly after the head and after the tail;
 * - with a failure: the failing call does not report a sink write failure, a later call is not refused with the
 *   wrong state, something reaches the destination after the failure, or the bytes written are not a prefix of the
 *   file written without the failure;
 * - a block leaks, or a released block still holds a payload secret. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wa_flightbox/wa_flightbox.h"

#include "encoding/wa_document_serialization.h"
#include "encoding/wa_growable_byte_buffer.h"
#include "encoding/wa_value_tree_internal.h"

#include "wa_test_device_profile_samples.h"
#include "wa_test_support.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#define WA_FUZZ_COMBINATION_COUNT 12u
#define WA_FUZZ_MAXIMUM_CHUNK_CALLS 64u
#define WA_FUZZ_MAXIMUM_CHUNK_LENGTH 8192u
#define WA_FUZZ_SEED 21u

static void wa_fuzz_fail(const char *reason)
{
    fprintf(stderr, "wa_fuzz_flightbox_file_framing: %s\n", reason);
    abort();
}

/* Growable byte array of the C allocator, out of the measured one */
typedef struct wa_fuzz_bytes {
    uint8_t *bytes;
    size_t length;
    size_t capacity;
} wa_fuzz_bytes_t;

static void wa_fuzz_append(wa_fuzz_bytes_t *vector, const uint8_t *bytes, size_t length)
{
    if (length == 0) {
        return;
    }
    if (vector->length + length > vector->capacity) {
        size_t capacity = vector->capacity == 0 ? 1024u : vector->capacity;
        uint8_t *grown_bytes;
        while (capacity < vector->length + length) {
            capacity *= 2u;
        }
        grown_bytes = (uint8_t *)realloc(vector->bytes, capacity);
        if (grown_bytes == NULL) {
            wa_fuzz_fail("out of memory");
        }
        vector->bytes = grown_bytes;
        vector->capacity = capacity;
    }
    memcpy(vector->bytes + vector->length, bytes, length);
    vector->length += length;
}

static wa_status_t wa_fuzz_write_to_bytes(void *sink_context, const uint8_t *bytes, size_t length)
{
    wa_fuzz_append((wa_fuzz_bytes_t *)sink_context, bytes, length);
    return WA_STATUS_OK;
}

/* A flightbox file destination keeping its bytes and the offsets of its commits, whose event of index
 * `failing_event_index` fails, as every later one */
typedef struct wa_fuzz_destination {
    wa_fuzz_bytes_t bytes;
    size_t event_count;
    size_t commit_offsets[2];
    size_t commit_count;
    size_t failing_event_index;
    int has_failed;
    size_t event_count_after_failure;
} wa_fuzz_destination_t;

static wa_status_t wa_fuzz_record(wa_fuzz_destination_t *destination, int is_commit, const uint8_t *bytes,
                                  size_t length)
{
    if (destination->has_failed) {
        destination->event_count_after_failure++;
        return WA_STATUS_SINK_WRITE_FAILURE;
    }
    if (destination->event_count == destination->failing_event_index) {
        destination->has_failed = 1;
        return WA_STATUS_SINK_WRITE_FAILURE;
    }
    destination->event_count++;
    if (is_commit) {
        if (destination->commit_count == 2u) {
            wa_fuzz_fail("more than two commits");
        }
        destination->commit_offsets[destination->commit_count++] = destination->bytes.length;
    } else {
        wa_fuzz_append(&destination->bytes, bytes, length);
    }
    return WA_STATUS_OK;
}

static wa_status_t wa_fuzz_write_to_destination(void *sink_context, const uint8_t *bytes, size_t length)
{
    return wa_fuzz_record((wa_fuzz_destination_t *)sink_context, 0, bytes, length);
}

static wa_status_t wa_fuzz_commit_destination(void *sink_context)
{
    return wa_fuzz_record((wa_fuzz_destination_t *)sink_context, 1, NULL, 0);
}

/* The nested_all_layer_kinds sample with the given payload cipher layers, each wrapping its key like the first layer
 * of the sample; loaded once per combination, with the C allocator */
static wa_device_profile_t *wa_fuzz_profiles[WA_FUZZ_COMBINATION_COUNT];
static wa_platform_hooks_t wa_fuzz_profile_hooks;

static void *wa_fuzz_allocate(void *allocator_context, size_t size)
{
    (void)allocator_context;
    return malloc(size == 0 ? 1u : size);
}

static void wa_fuzz_release(void *allocator_context, void *pointer, size_t size)
{
    (void)allocator_context;
    (void)size;
    free(pointer);
}

static int wa_fuzz_fill_no_random(void *random_context, uint8_t *buffer, size_t length)
{
    (void)random_context;
    (void)buffer;
    (void)length;
    return -1; /* Loading a profile draws nothing */
}

static void wa_fuzz_get_combination(size_t combination_index, const char *algos_out[2], size_t *layer_count_out)
{
    static const char *const algos[] = {"AES_CBC", "AES_EAX", "CHACHA20_POLY1305"};
    if (combination_index < 3u) {
        algos_out[0] = algos[combination_index];
        algos_out[1] = NULL;
        *layer_count_out = 1;
    } else {
        algos_out[0] = algos[(combination_index - 3u) / 3u];
        algos_out[1] = algos[(combination_index - 3u) % 3u];
        *layer_count_out = 2;
    }
}

static const wa_device_profile_t *wa_fuzz_get_profile(size_t combination_index)
{
    const wa_platform_hooks_t *platform_hooks = &wa_fuzz_profile_hooks;
    const char *algos[2];
    size_t layer_count = 0;
    size_t cbor_length = 0;
    uint8_t *cbor;
    wa_value_t *tree = NULL;
    wa_value_t *cryptoconf;
    wa_value_t *old_layers;
    wa_value_t *new_layers = NULL;
    wa_growable_byte_buffer_t buffer;
    size_t layer_index;
    if (wa_fuzz_profiles[combination_index] != NULL) {
        return wa_fuzz_profiles[combination_index];
    }
    wa_fuzz_profile_hooks.allocate = wa_fuzz_allocate;
    wa_fuzz_profile_hooks.release = wa_fuzz_release;
    wa_fuzz_profile_hooks.fill_random = wa_fuzz_fill_no_random;
    wa_fuzz_get_combination(combination_index, algos, &layer_count);
    cbor = wa_test_get_device_profile_sample_cbor("nested_all_layer_kinds", &cbor_length);
    if (cbor == NULL || wa_value_tree_decode_from_cbor(cbor, cbor_length, platform_hooks, &tree) != WA_STATUS_OK ||
        wa_value_create_array(platform_hooks, &new_layers) != WA_STATUS_OK) {
        wa_fuzz_fail("cannot decode the sample profile");
    }
    cryptoconf = wa_value_find_map_value_for_update(tree, "cryptoconf");
    old_layers = wa_value_map_take_value(cryptoconf, "payload_cipher_layers");
    for (layer_index = 0; layer_index < layer_count; ++layer_index) {
        wa_value_t *layer = NULL;
        wa_value_t *algo = NULL;
        if (wa_value_deep_copy(wa_value_get_array_item(old_layers, 0), platform_hooks, &layer) != WA_STATUS_OK ||
            wa_value_create_text(platform_hooks, algos[layer_index], strlen(algos[layer_index]), &algo) !=
                WA_STATUS_OK) {
            wa_fuzz_fail("cannot build a payload cipher layer");
        }
        wa_value_destroy(wa_value_map_take_value(layer, "payload_cipher_algo"));
        if (wa_value_map_add_consuming(layer, "payload_cipher_algo", algo) != WA_STATUS_OK ||
            wa_value_array_append(new_layers, layer) != WA_STATUS_OK) {
            wa_fuzz_fail("cannot build a payload cipher layer");
        }
    }
    wa_growable_byte_buffer_initialize(&buffer, platform_hooks, 0);
    if (wa_value_map_add_consuming(cryptoconf, "payload_cipher_layers", new_layers) != WA_STATUS_OK ||
        wa_document_serialize_to_buffer(tree, WA_DOCUMENT_FORMAT_CBOR, &buffer) != WA_STATUS_OK ||
        wa_device_profile_load_from_cbor(buffer.data, buffer.length, platform_hooks,
                                         &wa_fuzz_profiles[combination_index], NULL, 0) != WA_STATUS_OK) {
        wa_fuzz_fail("cannot load the profile of a layer combination");
    }
    wa_growable_byte_buffer_release(&buffer);
    wa_value_destroy(old_layers);
    wa_value_destroy(tree);
    free(cbor);
    return wa_fuzz_profiles[combination_index];
}

typedef struct wa_fuzz_chunk_calls {
    const uint8_t *payload;
    size_t offsets[WA_FUZZ_MAXIMUM_CHUNK_CALLS];
    size_t lengths[WA_FUZZ_MAXIMUM_CHUNK_CALLS];
    size_t count;
} wa_fuzz_chunk_calls_t;

static void wa_fuzz_check_platform(const wa_test_platform_t *platform)
{
    if (!wa_test_allocator_is_clean(&platform->allocator)) {
        wa_fuzz_fail("leaked or mismatched blocks");
    }
    if (platform->allocator.unwiped_secret_release_count != 0) {
        wa_fuzz_fail("a released block holds a payload secret");
    }
}

/* The offloaded WA-CBOR encryption of the same chunks and seed: its payload ciphertext, the length output by each
 * call (chunk calls, then the finalization), and its cryptainer */
static void wa_fuzz_run_offloaded(const wa_device_profile_t *device_profile, const wa_fuzz_chunk_calls_t *calls,
                                  wa_fuzz_bytes_t *ciphertext, size_t output_lengths[WA_FUZZ_MAXIMUM_CHUNK_CALLS + 1u],
                                  wa_fuzz_bytes_t *cryptainer)
{
    wa_test_platform_t *platform = wa_test_platform_create(WA_FUZZ_SEED);
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_output_sink_t payload_sink;
    wa_output_sink_t cryptainer_sink;
    size_t previous_length = 0;
    size_t index;
    payload_sink.write = wa_fuzz_write_to_bytes;
    payload_sink.sink_context = ciphertext;
    cryptainer_sink.write = wa_fuzz_write_to_bytes;
    cryptainer_sink.sink_context = cryptainer;
    options.platform_hooks = &platform->hooks;
    options.document_format = WA_DOCUMENT_FORMAT_CBOR;
    if (wa_cryptainer_encryptor_create_offloaded(device_profile, NULL, &options, &payload_sink, &encryptor, NULL, 0) !=
        WA_STATUS_OK) {
        wa_fuzz_fail("offloaded creation failed");
    }
    for (index = 0; index <= calls->count; ++index) {
        wa_status_t status = index < calls->count
                                 ? wa_cryptainer_encryptor_encrypt_chunk(encryptor, calls->payload + calls->offsets[index],
                                                                         calls->lengths[index])
                                 : wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
        if (status != WA_STATUS_OK) {
            wa_fuzz_fail("offloaded encryption failed");
        }
        output_lengths[index] = ciphertext->length - previous_length;
        previous_length = ciphertext->length;
    }
    if (wa_cryptainer_encryptor_write_cryptainer(encryptor, &cryptainer_sink) != WA_STATUS_OK) {
        wa_fuzz_fail("offloaded cryptainer not written");
    }
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_fuzz_check_platform(platform);
    wa_test_platform_destroy(platform);
}

/* The flightbox file of the chunks into `destination`: the length of the file after the creation and after each
 * call; returns the index of the call that failed (0 for the creation, calls->count + 1 for the finalization), or
 * WA_TEST_NO_FAILURE */
static size_t wa_fuzz_run_flightbox_file(const wa_device_profile_t *device_profile, const wa_fuzz_chunk_calls_t *calls,
                                         wa_fuzz_destination_t *destination,
                                         size_t call_ends[WA_FUZZ_MAXIMUM_CHUNK_CALLS + 2u])
{
    wa_test_platform_t *platform = wa_test_platform_create(WA_FUZZ_SEED);
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_flightbox_file_sink_t sink;
    size_t failed_call_index = WA_TEST_NO_FAILURE;
    size_t index;
    wa_status_t status;
    sink.write = wa_fuzz_write_to_destination;
    sink.commit = wa_fuzz_commit_destination;
    sink.sink_context = destination;
    options.platform_hooks = &platform->hooks;
    options.document_format = WA_DOCUMENT_FORMAT_BUILD_DEFAULT;
    status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, NULL, &options, &sink, &encryptor, NULL, 0);
    call_ends[0] = destination->bytes.length;
    if (status != WA_STATUS_OK) {
        if (status != WA_STATUS_SINK_WRITE_FAILURE || encryptor != NULL) {
            wa_fuzz_fail("a failed creation is not a sink write failure");
        }
        failed_call_index = 0;
    }
    for (index = 0; encryptor != NULL && index <= calls->count; ++index) {
        status = index < calls->count
                     ? wa_cryptainer_encryptor_encrypt_chunk(encryptor, calls->payload + calls->offsets[index],
                                                             calls->lengths[index])
                     : wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
        call_ends[index + 1u] = destination->bytes.length;
        if (failed_call_index != WA_TEST_NO_FAILURE) {
            if (status != WA_STATUS_WRONG_STATE) {
                wa_fuzz_fail("a call after a failure is not refused with the wrong state");
            }
        } else if (status != WA_STATUS_OK) {
            if (status != WA_STATUS_SINK_WRITE_FAILURE) {
                wa_fuzz_fail("a failed call is not a sink write failure");
            }
            failed_call_index = index + 1u;
        }
    }
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_fuzz_check_platform(platform);
    wa_test_platform_destroy(platform);
    return failed_call_index;
}

/* Read the head of a CBOR item; 0 when truncated or indefinite */
static int wa_fuzz_read_head(const uint8_t *bytes, size_t length, unsigned *major_type_out, uint64_t *argument_out,
                             size_t *header_length_out)
{
    unsigned additional_information;
    size_t argument_length;
    size_t index;
    uint64_t argument = 0;
    if (length == 0) {
        return 0;
    }
    *major_type_out = (unsigned)(bytes[0] >> 5);
    additional_information = (unsigned)(bytes[0] & 0x1Fu);
    if (additional_information <= 23u) {
        *argument_out = additional_information;
        *header_length_out = 1;
        return 1;
    }
    if (additional_information > 27u) {
        return 0;
    }
    argument_length = (size_t)1u << (additional_information - 24u);
    if (length < 1u + argument_length) {
        return 0;
    }
    for (index = 0; index < argument_length; ++index) {
        argument = (argument << 8) | bytes[1u + index];
    }
    *argument_out = argument;
    *header_length_out = 1u + argument_length;
    return 1;
}

static size_t wa_fuzz_get_shortest_header_length(uint64_t argument)
{
    if (argument <= 23u) {
        return 1;
    }
    if (argument <= 0xFFu) {
        return 2;
    }
    if (argument <= 0xFFFFu) {
        return 3;
    }
    return argument <= 0xFFFFFFFFu ? 5u : 9u;
}

/* The bytes of one call: one chunk item of `output_length` bytes equal to `expected_content`, or nothing when the
 * call outputs nothing; returns the length read */
static size_t wa_fuzz_check_call_chunk(const uint8_t *bytes, size_t length, const uint8_t *expected_content,
                                       size_t output_length)
{
    unsigned major_type = 0;
    uint64_t content_length = 0;
    size_t header_length = 0;
    if (output_length == 0) {
        return 0;
    }
    if (!wa_fuzz_read_head(bytes, length, &major_type, &content_length, &header_length) || major_type != 2u ||
        content_length != (uint64_t)output_length ||
        header_length != wa_fuzz_get_shortest_header_length(content_length) ||
        length - header_length < output_length || memcmp(bytes + header_length, expected_content, output_length) != 0) {
        wa_fuzz_fail("a call does not write one chunk item holding all its output");
    }
    return header_length + output_length;
}

static const uint8_t wa_fuzz_label[12] = {0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t payload[WA_FUZZ_MAXIMUM_CHUNK_CALLS * WA_FUZZ_MAXIMUM_CHUNK_LENGTH];
    static int is_payload_built = 0;
    const wa_device_profile_t *device_profile;
    wa_fuzz_chunk_calls_t calls;
    wa_fuzz_destination_t reference;
    wa_fuzz_destination_t destination;
    wa_fuzz_bytes_t ciphertext;
    wa_fuzz_bytes_t cryptainer;
    size_t output_lengths[WA_FUZZ_MAXIMUM_CHUNK_CALLS + 1u];
    size_t call_ends[WA_FUZZ_MAXIMUM_CHUNK_CALLS + 2u];
    size_t reference_call_ends[WA_FUZZ_MAXIMUM_CHUNK_CALLS + 2u];
    size_t failed_call_index;
    size_t payload_offset = 0;
    size_t index;
    if (size < 2u) {
        return 0;
    }
    if (!is_payload_built) {
        for (index = 0; index < sizeof(payload); ++index) {
            payload[index] = (uint8_t)(index * 7u + 3u);
        }
        is_payload_built = 1;
    }
    device_profile = wa_fuzz_get_profile(data[0] % WA_FUZZ_COMBINATION_COUNT);
    memset(&calls, 0, sizeof(calls));
    calls.payload = payload;
    for (index = 2; index + 1u < size && calls.count < WA_FUZZ_MAXIMUM_CHUNK_CALLS; index += 2u) {
        size_t length = (((size_t)data[index] << 8) | data[index + 1u]) % WA_FUZZ_MAXIMUM_CHUNK_LENGTH;
        calls.offsets[calls.count] = payload_offset;
        calls.lengths[calls.count] = length;
        calls.count++;
        payload_offset += length;
    }
    memset(&reference, 0, sizeof(reference));
    memset(&ciphertext, 0, sizeof(ciphertext));
    memset(&cryptainer, 0, sizeof(cryptainer));
    reference.failing_event_index = WA_TEST_NO_FAILURE;

    /* Without a failure: the offloaded outputs, framed */
    if (wa_fuzz_run_flightbox_file(device_profile, &calls, &reference, reference_call_ends) != WA_TEST_NO_FAILURE) {
        wa_fuzz_fail("a recording without failure failed");
    }
    wa_fuzz_run_offloaded(device_profile, &calls, &ciphertext, output_lengths, &cryptainer);
    if (reference.bytes.length < sizeof(wa_fuzz_label) + cryptainer.length ||
        memcmp(reference.bytes.bytes, wa_fuzz_label, sizeof(wa_fuzz_label)) != 0) {
        wa_fuzz_fail("no label");
    }
    if (reference.commit_count != 2u || reference.commit_offsets[0] != reference_call_ends[0] ||
        reference.commit_offsets[1] != reference.bytes.length) {
        wa_fuzz_fail("the commits are not after the head and after the tail");
    }
    {
        size_t ciphertext_offset = 0;
        for (index = 0; index <= calls.count; ++index) {
            size_t call_start = reference_call_ends[index];
            size_t call_end = reference_call_ends[index + 1u];
            size_t read_length;
            if (index == calls.count) {
                /* The finalization also writes the tail: the offloaded cryptainer */
                if (call_end - call_start < cryptainer.length ||
                    memcmp(reference.bytes.bytes + call_end - cryptainer.length, cryptainer.bytes,
                           cryptainer.length) != 0) {
                    wa_fuzz_fail("the tail is not the offloaded cryptainer");
                }
                call_end -= cryptainer.length;
            }
            read_length = wa_fuzz_check_call_chunk(reference.bytes.bytes + call_start, call_end - call_start,
                                                   ciphertext.bytes + ciphertext_offset, output_lengths[index]);
            if (read_length != call_end - call_start) {
                wa_fuzz_fail("a call writes more than its chunk item");
            }
            ciphertext_offset += output_lengths[index];
        }
        if (ciphertext_offset != ciphertext.length) {
            wa_fuzz_fail("the chunks are not the offloaded ciphertext");
        }
    }

    /* With a failure: a prefix, then nothing */
    if (data[1] != 0) {
        memset(&destination, 0, sizeof(destination));
        destination.failing_event_index = (size_t)data[1] - 1u;
        failed_call_index = wa_fuzz_run_flightbox_file(device_profile, &calls, &destination, call_ends);
        if (destination.event_count_after_failure != 0) {
            wa_fuzz_fail("an event after the failure");
        }
        if ((failed_call_index == WA_TEST_NO_FAILURE) != (destination.failing_event_index >= reference.event_count)) {
            wa_fuzz_fail("a failure of the destination is not reported");
        }
        if (destination.bytes.length > reference.bytes.length ||
            (destination.bytes.length > 0 &&
             memcmp(destination.bytes.bytes, reference.bytes.bytes, destination.bytes.length) != 0)) {
            wa_fuzz_fail("the bytes written before a failure are not a prefix of the file");
        }
        free(destination.bytes.bytes);
    }
    free(reference.bytes.bytes);
    free(ciphertext.bytes);
    free(cryptainer.bytes);
    return 0;
}
