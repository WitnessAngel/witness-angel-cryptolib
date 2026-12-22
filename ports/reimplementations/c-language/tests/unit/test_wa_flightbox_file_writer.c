/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* The flightbox file writer (section 11.1 of docs/specifications/flightbox_file_format.md, tasks 3.1 to 3.3 of the
 * OpenSpec change generalize-flightbox-file-format), as the Rust tests/flightbox_file_writer.rs: the head derived
 * from the tail (assumption D4), the equivalence with the offloaded WA-CBOR layout, one chunk item per call through
 * every layer combination, the commit points, the document format option, the size check, the failed state, the
 * memory bound and the wiping of the payload secrets, over a destination recording its events. In a build without
 * WA-CBOR, the creation is refused before any random draw.
 *
 * The files are parsed here with a minimal CBOR item reader: wacryptolib's reader checks them in the
 * interoperability suite. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "encoding/wa_document_serialization.h"
#include "encoding/wa_growable_byte_buffer.h"
#include "encoding/wa_value_tree_internal.h"
#include "wa_flightbox/wa_flightbox.h"
#include "wa_minimal_test_harness.h"
#include "wa_test_device_profile_samples.h"
#include "wa_test_document_reader.h"
#include "wa_test_support.h"
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
#include "core/wa_flightbox_file_framing.h"
#include "wa_device_profile_samples.h"
#endif

/* Check `condition`, printing `context` when it fails */
#define WA_CHECK_IN(context, condition)                                                       \
    do {                                                                                      \
        int wa_condition_holds_ = (condition) ? 1 : 0;                                        \
        if (!wa_condition_holds_) {                                                           \
            printf("    (in %s)\n", (context));                                               \
        }                                                                                     \
        (void)wa_test_check_condition(wa_condition_holds_, __FILE__, __LINE__, #condition);   \
    } while (0)

/* BYTE VECTORS AND RECORDING DESTINATION (C allocator, so that they are not measured) */

typedef struct byte_vector {
    uint8_t *bytes;
    size_t length;
    size_t capacity;
} byte_vector_t;

static void byte_vector_append(byte_vector_t *vector, const uint8_t *bytes, size_t length)
{
    if (length == 0) {
        return;
    }
    if (vector->length + length > vector->capacity) {
        size_t capacity = vector->capacity == 0 ? 256u : vector->capacity;
        uint8_t *grown_bytes;
        while (capacity < vector->length + length) {
            capacity *= 2u;
        }
        grown_bytes = (uint8_t *)realloc(vector->bytes, capacity);
        if (grown_bytes == NULL) {
            fprintf(stderr, "byte_vector_append: out of memory\n");
            abort();
        }
        vector->bytes = grown_bytes;
        vector->capacity = capacity;
    }
    memcpy(vector->bytes + vector->length, bytes, length);
    vector->length += length;
}

static void byte_vector_release(byte_vector_t *vector)
{
    free(vector->bytes);
    memset(vector, 0, sizeof(*vector));
}

#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
static int bytes_are_equal(const uint8_t *bytes_a, size_t length_a, const uint8_t *bytes_b, size_t length_b)
{
    return length_a == length_b && (length_a == 0 || memcmp(bytes_a, bytes_b, length_a) == 0);
}

static wa_status_t write_to_byte_vector(void *sink_context, const uint8_t *bytes, size_t length)
{
    byte_vector_append((byte_vector_t *)sink_context, bytes, length);
    return WA_STATUS_OK;
}

static wa_output_sink_t get_byte_vector_sink(byte_vector_t *vector)
{
    wa_output_sink_t sink;
    sink.write = write_to_byte_vector;
    sink.sink_context = vector;
    return sink;
}
#endif

typedef struct recorded_event {
    int is_commit;
    size_t offset; /* In the recorded bytes */
    size_t length;
} recorded_event_t;

/* A destination recording its writes and commits. The event of index `failing_event_index`, or the commit of number
 * `failing_commit_number` (1 for the first one), fails with `failure_status`, as every later event. With
 * `keeps_no_bytes`, only the counters are kept (large payloads). */
typedef struct recording_destination {
    byte_vector_t bytes;
    recorded_event_t *events;
    size_t event_capacity;
    size_t event_count;
    size_t commit_count;
    size_t total_length;
    size_t failing_event_index;
    size_t failing_commit_number;
    wa_status_t failure_status;
    int has_failed;
    size_t event_count_after_failure;
    int keeps_no_bytes;
    wa_flightbox_file_sink_t sink;
} recording_destination_t;

static wa_status_t record_event(recording_destination_t *destination, int is_commit, const uint8_t *bytes,
                                size_t length)
{
    if (destination->has_failed) {
        destination->event_count_after_failure++;
        return destination->failure_status;
    }
    if (destination->event_count == destination->failing_event_index ||
        (is_commit && destination->commit_count + 1u == destination->failing_commit_number)) {
        destination->has_failed = 1;
        return destination->failure_status;
    }
    if (!destination->keeps_no_bytes) {
        if (destination->event_count == destination->event_capacity) {
            size_t capacity = destination->event_capacity == 0 ? 64u : destination->event_capacity * 2u;
            recorded_event_t *events =
                (recorded_event_t *)realloc(destination->events, capacity * sizeof(recorded_event_t));
            if (events == NULL) {
                fprintf(stderr, "record_event: out of memory\n");
                abort();
            }
            destination->events = events;
            destination->event_capacity = capacity;
        }
        destination->events[destination->event_count].is_commit = is_commit;
        destination->events[destination->event_count].offset = destination->bytes.length;
        destination->events[destination->event_count].length = length;
        byte_vector_append(&destination->bytes, bytes, length);
    }
    destination->event_count++;
    destination->commit_count += is_commit ? 1u : 0u;
    destination->total_length += length;
    return WA_STATUS_OK;
}

static wa_status_t write_to_recording_destination(void *sink_context, const uint8_t *bytes, size_t length)
{
    return record_event((recording_destination_t *)sink_context, 0, bytes, length);
}

static wa_status_t commit_recording_destination(void *sink_context)
{
    return record_event((recording_destination_t *)sink_context, 1, NULL, 0);
}

static void recording_destination_initialize(recording_destination_t *destination)
{
    memset(destination, 0, sizeof(*destination));
    destination->failing_event_index = WA_TEST_NO_FAILURE;
    destination->failure_status = WA_STATUS_SINK_WRITE_FAILURE;
    destination->sink.write = write_to_recording_destination;
    destination->sink.commit = commit_recording_destination;
    destination->sink.sink_context = destination;
}

static void recording_destination_release(recording_destination_t *destination)
{
    byte_vector_release(&destination->bytes);
    free(destination->events);
    destination->events = NULL;
    destination->event_capacity = 0;
}

static wa_status_t create_flightbox_file(wa_test_platform_t *platform, const wa_device_profile_t *device_profile,
                                         const wa_value_t *metadata_or_null, wa_document_format_t document_format,
                                         recording_destination_t *destination, wa_cryptainer_encryptor_t **encryptor_out)
{
    wa_cryptainer_encryptor_options_t options;
    options.platform_hooks = &platform->hooks;
    options.document_format = document_format;
    return wa_cryptainer_encryptor_create_flightbox_file(device_profile, metadata_or_null, &options,
                                                         &destination->sink, encryptor_out, NULL, 0);
}

#if WA_DOCUMENT_FORMAT_CBOR_ENABLED

/* Whether the events of `destination` are the first `event_count` events of `reference` */
static int events_are_prefix(const recording_destination_t *destination, const recording_destination_t *reference,
                             size_t event_count)
{
    size_t index;
    if (destination->event_count != event_count || reference->event_count < event_count) {
        return 0;
    }
    for (index = 0; index < event_count; ++index) {
        const recorded_event_t *event = &destination->events[index];
        const recorded_event_t *reference_event = &reference->events[index];
        if (event->is_commit != reference_event->is_commit || event->length != reference_event->length ||
            event->offset != reference_event->offset) {
            return 0;
        }
    }
    return destination->bytes.length <= reference->bytes.length &&
           (destination->bytes.length == 0 ||
            memcmp(destination->bytes.bytes, reference->bytes.bytes, destination->bytes.length) == 0);
}

static size_t get_first_commit_index(const recording_destination_t *destination)
{
    size_t index;
    for (index = 0; index < destination->event_count; ++index) {
        if (destination->events[index].is_commit) {
            return index;
        }
    }
    return WA_TEST_NO_FAILURE;
}

/* MINIMAL READER OF CBOR ITEMS AND FLIGHTBOX FILES */

static const uint8_t expected_label[12] = {0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52};

#define MAXIMUM_DOCUMENT_SIZE ((size_t)16u * 1024u * 1024u)

/* Major type, argument and header length of the CBOR item at the start of `bytes` (definite lengths only); 0 when
 * truncated or indefinite */
static int read_cbor_head(const uint8_t *bytes, size_t length, unsigned *major_type_out, uint64_t *argument_out,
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

/* The encoded length of the CBOR item at the start of `bytes`, 0 when it is malformed or truncated */
static size_t get_cbor_item_length(const uint8_t *bytes, size_t length)
{
    unsigned major_type = 0;
    uint64_t argument = 0;
    size_t header_length = 0;
    uint64_t nested_item_count;
    uint64_t item_index;
    size_t offset;
    if (!read_cbor_head(bytes, length, &major_type, &argument, &header_length)) {
        return 0;
    }
    switch (major_type) {
    case 0:
    case 1:
    case 7:
        return header_length;
    case 2:
    case 3:
        return argument > (uint64_t)(length - header_length) ? 0 : header_length + (size_t)argument;
    case 4:
        nested_item_count = argument;
        break;
    case 5:
        nested_item_count = argument * 2u;
        break;
    default:
        nested_item_count = 1; /* A tag, around one item */
        break;
    }
    offset = header_length;
    for (item_index = 0; item_index < nested_item_count; ++item_index) {
        size_t item_length = get_cbor_item_length(bytes + offset, length - offset);
        if (item_length == 0) {
            return 0;
        }
        offset += item_length;
    }
    return offset;
}

static size_t get_shortest_header_length(uint64_t argument)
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

#define MAXIMUM_PARSED_CHUNK_COUNT 256u

/* The items of a flightbox file written by the writer: the head, the chunk contents, and the tail if any (offsets
 * in the file bytes) */
typedef struct parsed_flightbox_file {
    size_t head_offset;
    size_t head_length;
    size_t chunk_count;
    size_t chunk_offsets[MAXIMUM_PARSED_CHUNK_COUNT];
    size_t chunk_lengths[MAXIMUM_PARSED_CHUNK_COUNT];
    byte_vector_t ciphertext;
    int has_tail;
    size_t tail_offset;
    size_t tail_length;
} parsed_flightbox_file_t;

/* Read the chunk items at the start of `bytes`, checking that their headers are in their shortest form and that
 * none is empty: the length read, and their count (their offsets and contents go to `parsed_or_null`, with
 * `base_offset` added) */
static size_t read_chunk_items(const uint8_t *bytes, size_t length, size_t base_offset,
                               parsed_flightbox_file_t *parsed_or_null, size_t *chunk_count_out, int *is_valid_out)
{
    size_t offset = 0;
    *chunk_count_out = 0;
    *is_valid_out = 1;
    while (offset < length && bytes[offset] >> 5 == 2) {
        unsigned major_type = 0;
        uint64_t content_length = 0;
        size_t header_length = 0;
        if (!read_cbor_head(bytes + offset, length - offset, &major_type, &content_length, &header_length) ||
            header_length != get_shortest_header_length(content_length) || content_length == 0 ||
            content_length > (uint64_t)(length - offset - header_length)) {
            *is_valid_out = 0;
            return offset;
        }
        if (parsed_or_null != NULL) {
            if (parsed_or_null->chunk_count == MAXIMUM_PARSED_CHUNK_COUNT) {
                *is_valid_out = 0;
                return offset;
            }
            parsed_or_null->chunk_offsets[parsed_or_null->chunk_count] = base_offset + offset + header_length;
            parsed_or_null->chunk_lengths[parsed_or_null->chunk_count] = (size_t)content_length;
            parsed_or_null->chunk_count++;
            byte_vector_append(&parsed_or_null->ciphertext, bytes + offset + header_length, (size_t)content_length);
        }
        (*chunk_count_out)++;
        offset += header_length + (size_t)content_length;
    }
    return offset;
}

/* Parse a flightbox file of the writer: the label, the head (a map), chunk items, then at most the tail (a map,
 * ending the file); 0 when the file is not so */
static int parse_flightbox_file(const uint8_t *bytes, size_t length, parsed_flightbox_file_t *parsed)
{
    size_t chunks_length;
    size_t chunk_count = 0;
    size_t offset;
    int is_valid = 0;
    memset(parsed, 0, sizeof(*parsed));
    if (length < sizeof(expected_label) || memcmp(bytes, expected_label, sizeof(expected_label)) != 0) {
        return 0;
    }
    parsed->head_offset = sizeof(expected_label);
    parsed->head_length = get_cbor_item_length(bytes + parsed->head_offset, length - parsed->head_offset);
    if (parsed->head_length == 0 || bytes[parsed->head_offset] >> 5 != 5) {
        return 0;
    }
    offset = parsed->head_offset + parsed->head_length;
    chunks_length = read_chunk_items(bytes + offset, length - offset, offset, parsed, &chunk_count, &is_valid);
    if (!is_valid) {
        return 0;
    }
    offset += chunks_length;
    if (offset == length) {
        return 1;
    }
    parsed->has_tail = 1;
    parsed->tail_offset = offset;
    parsed->tail_length = length - offset;
    return bytes[offset] >> 5 == 5 && get_cbor_item_length(bytes + offset, length - offset) == length - offset;
}

static void parsed_flightbox_file_release(parsed_flightbox_file_t *parsed)
{
    byte_vector_release(&parsed->ciphertext);
}

/* LATE FIELDS (section 7 of the format specification) */

static void reset_signature_entries(wa_value_t *signature_entries_or_null)
{
    size_t index;
    if (wa_value_get_type(signature_entries_or_null) != WA_VALUE_TYPE_ARRAY) {
        return;
    }
    for (index = 0; index < wa_value_get_item_count(signature_entries_or_null); ++index) {
        /* The tree is the caller's, so not const */
        wa_value_t *entry = (wa_value_t *)wa_value_get_array_item(signature_entries_or_null, index);
        if (wa_value_get_type(entry) == WA_VALUE_TYPE_MAP) {
            wa_value_destroy(wa_value_map_take_value(entry, "payload_digest_value"));
            wa_value_destroy(wa_value_map_take_value(entry, "payload_signature_struct"));
        }
    }
}

static int replace_map_value(wa_value_t *map, const char *key, wa_value_t *value)
{
    wa_value_destroy(wa_value_map_take_value(map, key));
    return wa_value_map_add_consuming(map, key, value) == WA_STATUS_OK;
}

/* Reset the late fields of a cryptainer tree, as for a head */
static int reset_late_fields(const wa_platform_hooks_t *platform_hooks, wa_value_t *cryptainer)
{
    wa_value_t *state = NULL;
    wa_value_t *layers;
    size_t index;
    if (wa_value_create_text(platform_hooks, "STARTED", 7, &state) != WA_STATUS_OK ||
        !replace_map_value(cryptainer, "cryptainer_state", state)) {
        return 0;
    }
    layers = wa_value_find_map_value_for_update(cryptainer, "payload_cipher_layers");
    for (index = 0; wa_value_get_type(layers) == WA_VALUE_TYPE_ARRAY && index < wa_value_get_item_count(layers);
         ++index) {
        wa_value_t *layer = (wa_value_t *)wa_value_get_array_item(layers, index);
        wa_value_t *null_value = NULL;
        if (wa_value_get_type(layer) != WA_VALUE_TYPE_MAP) {
            continue;
        }
        if (wa_value_create_null(platform_hooks, &null_value) != WA_STATUS_OK ||
            !replace_map_value(layer, "payload_macs", null_value)) {
            return 0;
        }
        reset_signature_entries(wa_value_find_map_value_for_update(layer, "payload_ciphertext_signatures"));
        reset_signature_entries(wa_value_find_map_value_for_update(layer, "payload_signatures"));
    }
    reset_signature_entries(wa_value_find_map_value_for_update(cryptainer, "payload_plaintext_signatures"));
    return 1;
}

/* PROFILES, PAYLOADS AND RUNS */

static uint8_t *build_payload(size_t length)
{
    uint8_t *payload = (uint8_t *)malloc(length + 1u);
    size_t index;
    if (payload == NULL) {
        fprintf(stderr, "build_payload: out of memory\n");
        abort();
    }
    for (index = 0; index < length; ++index) {
        payload[index] = (uint8_t)(index * 7u + 3u);
    }
    return payload;
}

/* {"device_id": "fb-07", "sequence": 42} */
static wa_value_t *build_sample_metadata(const wa_platform_hooks_t *platform_hooks)
{
    wa_value_t *metadata = NULL;
    wa_value_t *device_id = NULL;
    wa_value_t *sequence = NULL;
    if (wa_value_create_map(platform_hooks, &metadata) != WA_STATUS_OK ||
        wa_value_create_text(platform_hooks, "fb-07", 5, &device_id) != WA_STATUS_OK ||
        wa_value_map_add_consuming(metadata, "device_id", device_id) != WA_STATUS_OK ||
        wa_value_create_integer(platform_hooks, 42, &sequence) != WA_STATUS_OK ||
        wa_value_map_add_consuming(metadata, "sequence", sequence) != WA_STATUS_OK) {
        wa_value_destroy(metadata);
        return NULL;
    }
    return metadata;
}

/* The nested_all_layer_kinds sample with the given payload cipher layers, each wrapping its key like the first layer
 * of the sample (one ECIES_X25519 layer, quick to compute) */
static wa_device_profile_t *load_profile_with_payload_cipher_algos(const wa_platform_hooks_t *platform_hooks,
                                                                   const char *const *payload_cipher_algos,
                                                                   size_t layer_count)
{
    size_t cbor_length = 0;
    uint8_t *cbor = wa_test_get_device_profile_sample_cbor("nested_all_layer_kinds", &cbor_length);
    wa_value_t *tree = NULL;
    wa_value_t *cryptoconf;
    wa_value_t *old_layers = NULL;
    wa_value_t *new_layers = NULL;
    wa_device_profile_t *device_profile = NULL;
    wa_growable_byte_buffer_t buffer;
    size_t layer_index;
    int is_built = 0;
    wa_growable_byte_buffer_initialize(&buffer, platform_hooks, 0);
    if (cbor != NULL && wa_value_tree_decode_from_cbor(cbor, cbor_length, platform_hooks, &tree) == WA_STATUS_OK &&
        wa_value_create_array(platform_hooks, &new_layers) == WA_STATUS_OK) {
        cryptoconf = wa_value_find_map_value_for_update(tree, "cryptoconf");
        old_layers = wa_value_map_take_value(cryptoconf, "payload_cipher_layers");
        is_built = wa_value_get_array_item(old_layers, 0) != NULL;
        for (layer_index = 0; is_built && layer_index < layer_count; ++layer_index) {
            wa_value_t *layer = NULL;
            wa_value_t *algo = NULL;
            const char *algo_name = payload_cipher_algos[layer_index];
            is_built = wa_value_deep_copy(wa_value_get_array_item(old_layers, 0), platform_hooks, &layer) ==
                           WA_STATUS_OK &&
                       wa_value_create_text(platform_hooks, algo_name, strlen(algo_name), &algo) == WA_STATUS_OK &&
                       replace_map_value(layer, "payload_cipher_algo", algo);
            if (is_built && wa_value_array_append(new_layers, layer) != WA_STATUS_OK) {
                is_built = 0;
            }
            if (!is_built) {
                wa_value_destroy(layer);
            }
        }
        if (is_built) {
            is_built = wa_value_map_add_consuming(cryptoconf, "payload_cipher_layers", new_layers) == WA_STATUS_OK;
            new_layers = NULL;
        }
        is_built = is_built && wa_document_serialize_to_buffer(tree, WA_DOCUMENT_FORMAT_CBOR, &buffer) == WA_STATUS_OK &&
                   wa_device_profile_load_from_cbor(buffer.data, buffer.length, platform_hooks, &device_profile, NULL,
                                                    0) == WA_STATUS_OK;
    }
    (void)is_built;
    wa_value_destroy(new_layers);
    wa_value_destroy(old_layers);
    wa_value_destroy(tree);
    wa_growable_byte_buffer_release(&buffer);
    free(cbor);
    return device_profile;
}

#define MAXIMUM_CALL_COUNT 160u

/* Chunk calls over a payload, as Rust's split_payload: the given lengths (cut at the end of the payload), then the
 * rest of the payload, if any, as one more chunk */
typedef struct chunk_plan {
    const uint8_t *payload;
    size_t offsets[MAXIMUM_CALL_COUNT];
    size_t lengths[MAXIMUM_CALL_COUNT];
    size_t count;
} chunk_plan_t;

static void plan_chunks(chunk_plan_t *plan, const uint8_t *payload, size_t payload_length,
                        const size_t *chunk_lengths, size_t chunk_length_count)
{
    size_t offset = 0;
    size_t index;
    memset(plan, 0, sizeof(*plan));
    plan->payload = payload;
    for (index = 0; index < chunk_length_count && plan->count < MAXIMUM_CALL_COUNT; ++index) {
        size_t end = payload_length - offset < chunk_lengths[index] ? payload_length : offset + chunk_lengths[index];
        plan->offsets[plan->count] = offset;
        plan->lengths[plan->count] = end - offset;
        plan->count++;
        offset = end;
    }
    if (offset < payload_length && plan->count < MAXIMUM_CALL_COUNT) {
        plan->offsets[plan->count] = offset;
        plan->lengths[plan->count] = payload_length - offset;
        plan->count++;
    }
}

/* An offloaded WA-CBOR encryption, with the payload ciphertext length output by each chunk call and by the
 * finalization */
typedef struct offloaded_run {
    byte_vector_t cryptainer;
    byte_vector_t payload_ciphertext;
    size_t output_lengths[MAXIMUM_CALL_COUNT + 1u];
    size_t output_count;
    size_t random_call_count;
} offloaded_run_t;

static int run_offloaded(const wa_device_profile_t *device_profile, const wa_value_t *metadata_or_null, uint64_t seed,
                         const chunk_plan_t *plan, offloaded_run_t *run)
{
    wa_test_platform_t *platform = wa_test_platform_create(seed);
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_output_sink_t payload_sink;
    wa_output_sink_t cryptainer_sink;
    size_t previous_length = 0;
    size_t index;
    wa_status_t status;
    memset(run, 0, sizeof(*run));
    payload_sink = get_byte_vector_sink(&run->payload_ciphertext);
    cryptainer_sink = get_byte_vector_sink(&run->cryptainer);
    options.platform_hooks = &platform->hooks;
    options.document_format = WA_DOCUMENT_FORMAT_CBOR;
    status = wa_cryptainer_encryptor_create_offloaded(device_profile, metadata_or_null, &options, &payload_sink,
                                                      &encryptor, NULL, 0);
    for (index = 0; status == WA_STATUS_OK && index < plan->count; ++index) {
        status = wa_cryptainer_encryptor_encrypt_chunk(encryptor, plan->payload + plan->offsets[index],
                                                       plan->lengths[index]);
        run->output_lengths[run->output_count++] = run->payload_ciphertext.length - previous_length;
        previous_length = run->payload_ciphertext.length;
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
        run->output_lengths[run->output_count++] = run->payload_ciphertext.length - previous_length;
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_write_cryptainer(encryptor, &cryptainer_sink);
    }
    run->random_call_count = platform->random_generator.call_count;
    wa_cryptainer_encryptor_destroy(encryptor);
    WA_CHECK_STATUS(status, WA_STATUS_OK);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
    return status == WA_STATUS_OK;
}

static void offloaded_run_release(offloaded_run_t *run)
{
    byte_vector_release(&run->cryptainer);
    byte_vector_release(&run->payload_ciphertext);
}

/* The cryptainer suffix of `encryptor` is WA_FLIGHTBOX_FILE_SUFFIX, the same static string in every state */
static void check_flightbox_file_suffix(const wa_cryptainer_encryptor_t *encryptor)
{
    const char *suffix = wa_cryptainer_encryptor_get_cryptainer_suffix(encryptor);
    WA_CHECK(suffix != NULL && strcmp(suffix, ".flightbox") == 0);
    WA_CHECK(suffix != NULL && strcmp(suffix, WA_FLIGHTBOX_FILE_SUFFIX) == 0);
}

/* A flightbox file encryption, with the length of the file after the creation, after each chunk call and after the
 * finalization */
typedef struct flightbox_file_run {
    recording_destination_t destination;
    size_t call_ends[MAXIMUM_CALL_COUNT + 2u];
    size_t call_end_count;
    size_t random_call_count;
    byte_vector_t finished_tail; /* Written by wa_cryptainer_encryptor_write_cryptainer() */
} flightbox_file_run_t;

static int run_flightbox_file(const wa_device_profile_t *device_profile, const wa_value_t *metadata_or_null,
                              wa_document_format_t document_format, uint64_t seed, const chunk_plan_t *plan,
                              flightbox_file_run_t *run)
{
    wa_test_platform_t *platform = wa_test_platform_create(seed);
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_output_sink_t tail_sink;
    size_t index;
    wa_status_t status;
    memset(run, 0, sizeof(*run));
    recording_destination_initialize(&run->destination);
    tail_sink = get_byte_vector_sink(&run->finished_tail);
    options.platform_hooks = &platform->hooks;
    options.document_format = document_format;
    status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, metadata_or_null, &options,
                                                           &run->destination.sink, &encryptor, NULL, 0);
    if (status == WA_STATUS_OK) {
        WA_CHECK(wa_cryptainer_encryptor_is_flightbox_file(encryptor));
        WA_CHECK(wa_cryptainer_encryptor_is_offloaded(encryptor));
        WA_CHECK(wa_cryptainer_encryptor_get_document_format(encryptor) == WA_DOCUMENT_FORMAT_CBOR);
        check_flightbox_file_suffix(encryptor);
        run->call_ends[run->call_end_count++] = run->destination.bytes.length;
    }
    for (index = 0; status == WA_STATUS_OK && index < plan->count; ++index) {
        status = wa_cryptainer_encryptor_encrypt_chunk(encryptor, plan->payload + plan->offsets[index],
                                                       plan->lengths[index]);
        check_flightbox_file_suffix(encryptor);
        run->call_ends[run->call_end_count++] = run->destination.bytes.length;
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
        check_flightbox_file_suffix(encryptor);
        run->call_ends[run->call_end_count++] = run->destination.bytes.length;
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_write_cryptainer(encryptor, &tail_sink);
        check_flightbox_file_suffix(encryptor);
    }
    run->random_call_count = platform->random_generator.call_count;
    wa_cryptainer_encryptor_destroy(encryptor);
    WA_CHECK_STATUS(status, WA_STATUS_OK);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
    wa_test_platform_destroy(platform);
    return status == WA_STATUS_OK;
}

static void flightbox_file_run_release(flightbox_file_run_t *run)
{
    recording_destination_release(&run->destination);
    byte_vector_release(&run->finished_tail);
}

static const wa_value_t *find_path(const wa_value_t *tree, const char *key, const char *nested_key_or_null)
{
    const wa_value_t *value = wa_value_find_map_value(tree, key);
    return nested_key_or_null == NULL ? value : wa_value_find_map_value(value, nested_key_or_null);
}

/* The number of payload cipher layers of a cryptainer tree which are not AES_CBC */
static size_t count_authenticated_payload_layers(const wa_value_t *cryptainer)
{
    const wa_value_t *layers = wa_value_find_map_value(cryptainer, "payload_cipher_layers");
    size_t count = 0;
    size_t index;
    for (index = 0; index < wa_value_get_item_count(layers); ++index) {
        const wa_value_t *algo = wa_value_find_map_value(wa_value_get_array_item(layers, index), "payload_cipher_algo");
        count += wa_value_is_text_equal_to(algo, "AES_CBC") ? 0u : 1u;
    }
    return count;
}

/* Check a flightbox file against the offloaded encryption of the same seed and chunks: equivalence, head derived from
 * the tail, one chunk item per call holding all its output */
static void check_against_offloaded(const flightbox_file_run_t *flightbox_file, const offloaded_run_t *offloaded,
                                    const char *context)
{
    wa_test_platform_t *platform = wa_test_platform_create(1u); /* For the trees of the checks */
    const uint8_t *file_bytes = flightbox_file->destination.bytes.bytes;
    parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
    wa_value_t *tail_tree = NULL;
    wa_value_t *head_tree = NULL;
    wa_growable_byte_buffer_t reset_tail;
    const uint8_t *head;
    const uint8_t *tail;
    size_t ciphertext_offset = 0;
    size_t call_index;
    wa_growable_byte_buffer_initialize(&reset_tail, &platform->hooks, 0);
    WA_REQUIRE(parsed != NULL);
    WA_CHECK_IN(context, parse_flightbox_file(file_bytes, flightbox_file->destination.bytes.length, parsed));
    WA_CHECK_IN(context, parsed->has_tail);
    if (!parsed->has_tail) {
        parsed_flightbox_file_release(parsed);
        free(parsed);
        wa_test_platform_destroy(platform);
        return;
    }
    head = file_bytes + parsed->head_offset;
    tail = file_bytes + parsed->tail_offset;
    WA_CHECK_IN(context, bytes_are_equal(tail, parsed->tail_length, offloaded->cryptainer.bytes,
                                         offloaded->cryptainer.length)); /* The tail is the .crypt.cbor document */
    WA_CHECK_IN(context, bytes_are_equal(flightbox_file->finished_tail.bytes, flightbox_file->finished_tail.length,
                                         tail, parsed->tail_length)); /* The finished cryptainer writes the tail */
    WA_CHECK_IN(context, bytes_are_equal(parsed->ciphertext.bytes, parsed->ciphertext.length,
                                         offloaded->payload_ciphertext.bytes,
                                         offloaded->payload_ciphertext.length)); /* The chunks are the .payload */
    WA_CHECK_IN(context, flightbox_file->random_call_count == offloaded->random_call_count);
    WA_CHECK_IN(context, flightbox_file->random_call_count > 0);

    /* Assumption D4: the head is the reset tail, and the tail tree is the finished cryptainer */
    WA_CHECK_IN(context, wa_test_read_document(&platform->hooks, WA_DOCUMENT_FORMAT_CBOR, tail, parsed->tail_length,
                                               &tail_tree) == WA_STATUS_OK);
    WA_CHECK_IN(context, wa_test_read_document(&platform->hooks, WA_DOCUMENT_FORMAT_CBOR, head, parsed->head_length,
                                               &head_tree) == WA_STATUS_OK);
    WA_CHECK_IN(context, wa_value_is_text_equal_to(find_path(tail_tree, "cryptainer_state", NULL), "FINISHED"));
    WA_CHECK_IN(context, wa_value_is_text_equal_to(find_path(head_tree, "cryptainer_state", NULL), "STARTED"));
    WA_CHECK_IN(context, wa_value_is_text_equal_to(
                             find_path(head_tree, "payload_ciphertext_struct", "ciphertext_location"), "offloaded"));
    WA_CHECK_IN(context, tail_tree != NULL && reset_late_fields(&platform->hooks, tail_tree) &&
                             wa_document_serialize_to_buffer(tail_tree, WA_DOCUMENT_FORMAT_CBOR, &reset_tail) ==
                                 WA_STATUS_OK &&
                             bytes_are_equal(reset_tail.data, reset_tail.length, head, parsed->head_length));
    WA_CHECK_IN(context, parsed->head_length <= MAXIMUM_DOCUMENT_SIZE && parsed->tail_length <= MAXIMUM_DOCUMENT_SIZE);
    /* The tail size used by the size check at creation */
    WA_CHECK_IN(context, parsed->tail_length ==
                             parsed->head_length + 1u + 21u * count_authenticated_payload_layers(head_tree));

    /* One chunk item per call, holding all the ciphertext of the call (none when there is none) */
    WA_CHECK_IN(context, flightbox_file->call_end_count == offloaded->output_count + 1u);
    WA_CHECK_IN(context, flightbox_file->call_end_count > 0 &&
                             flightbox_file->call_ends[0] == sizeof(expected_label) + parsed->head_length);
    for (call_index = 0; call_index < offloaded->output_count && call_index + 1u < flightbox_file->call_end_count;
         ++call_index) {
        size_t call_start = flightbox_file->call_ends[call_index];
        size_t call_end = flightbox_file->call_ends[call_index + 1u];
        size_t output_length = offloaded->output_lengths[call_index];
        size_t chunk_count = 0;
        int is_valid = 0;
        size_t items_length;
        parsed_flightbox_file_t *call_items = (parsed_flightbox_file_t *)calloc(1, sizeof(*call_items));
        WA_REQUIRE(call_items != NULL);
        if (call_index + 1u == offloaded->output_count) {
            call_end -= parsed->tail_length; /* The finalization also writes the tail */
        }
        items_length = read_chunk_items(file_bytes + call_start, call_end - call_start, call_start, call_items,
                                        &chunk_count, &is_valid);
        WA_CHECK_IN(context, is_valid && items_length == call_end - call_start); /* Chunk items only */
        if (output_length == 0) {
            WA_CHECK_IN(context, chunk_count == 0); /* Nothing output, no chunk */
        } else {
            WA_CHECK_IN(context, chunk_count == 1);
            WA_CHECK_IN(context, call_items->chunk_lengths[0] == output_length);
            WA_CHECK_IN(context,
                        ciphertext_offset + output_length <= offloaded->payload_ciphertext.length &&
                            bytes_are_equal(call_items->ciphertext.bytes, call_items->ciphertext.length,
                                            offloaded->payload_ciphertext.bytes + ciphertext_offset, output_length));
        }
        ciphertext_offset += output_length;
        parsed_flightbox_file_release(call_items);
        free(call_items);
    }
    wa_value_destroy(tail_tree);
    wa_value_destroy(head_tree);
    wa_growable_byte_buffer_release(&reset_tail);
    parsed_flightbox_file_release(parsed);
    free(parsed);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

static void run_and_check_against_offloaded(const wa_device_profile_t *device_profile,
                                            const wa_value_t *metadata_or_null, uint64_t seed,
                                            const chunk_plan_t *plan, const char *context)
{
    flightbox_file_run_t *flightbox_file = (flightbox_file_run_t *)calloc(1, sizeof(*flightbox_file));
    offloaded_run_t *offloaded = (offloaded_run_t *)calloc(1, sizeof(*offloaded));
    WA_REQUIRE(flightbox_file != NULL && offloaded != NULL);
    if (run_flightbox_file(device_profile, metadata_or_null, WA_DOCUMENT_FORMAT_CBOR, seed, plan, flightbox_file) &&
        run_offloaded(device_profile, metadata_or_null, seed, plan, offloaded)) {
        check_against_offloaded(flightbox_file, offloaded, context);
    } else {
        WA_CHECK_IN(context, 0);
    }
    flightbox_file_run_release(flightbox_file);
    offloaded_run_release(offloaded);
    free(flightbox_file);
    free(offloaded);
}

/* TESTS */

static void test_constants_and_options_of_flightbox_files(void)
{
    static const wa_document_format_t accepted_formats[] = {WA_DOCUMENT_FORMAT_BUILD_DEFAULT,
                                                            WA_DOCUMENT_FORMAT_CBOR};
    wa_test_platform_t *platform = wa_test_platform_create(3u);
    wa_device_profile_t *device_profile = NULL;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_cryptainer_encryptor_options_t options;
    recording_destination_t destination;
    wa_flightbox_file_sink_t incomplete_sink;
    wa_test_memory_sink_t payload_sink;
    size_t index;
    WA_CHECK_TEXT(WA_FLIGHTBOX_FILE_SUFFIX, strlen(WA_FLIGHTBOX_FILE_SUFFIX), ".flightbox");
    WA_CHECK_TEXT(WA_TEMPORARY_FILE_SUFFIX, strlen(WA_TEMPORARY_FILE_SUFFIX), "~");
    WA_CHECK_TEXT(WA_OFFLOADED_PAYLOAD_SUFFIX, strlen(WA_OFFLOADED_PAYLOAD_SUFFIX), ".payload");
    WA_REQUIRE(platform != NULL);
    WA_REQUIRE_STATUS(wa_test_load_device_profile_sample("minimal_rsa_authenticator", &platform->hooks,
                                                         &device_profile),
                      WA_STATUS_OK);
    for (index = 0; index < sizeof(accepted_formats) / sizeof(accepted_formats[0]); ++index) {
        recording_destination_initialize(&destination);
        WA_CHECK_STATUS(create_flightbox_file(platform, device_profile, NULL, accepted_formats[index], &destination,
                                              &encryptor),
                        WA_STATUS_OK);
        WA_CHECK(wa_cryptainer_encryptor_get_document_format(encryptor) == WA_DOCUMENT_FORMAT_CBOR);
        WA_CHECK(wa_cryptainer_encryptor_is_offloaded(encryptor) && wa_cryptainer_encryptor_is_flightbox_file(encryptor));
        check_flightbox_file_suffix(encryptor);
        wa_cryptainer_encryptor_destroy(encryptor);
        encryptor = NULL;
        recording_destination_release(&destination);
    }

    /* The other layouts are not flightbox files */
    options.platform_hooks = &platform->hooks;
    options.document_format = WA_DOCUMENT_FORMAT_BUILD_DEFAULT;
    WA_REQUIRE_STATUS(wa_cryptainer_encryptor_create_inline(device_profile, NULL, &options, &encryptor, NULL, 0),
                      WA_STATUS_OK);
    WA_CHECK(!wa_cryptainer_encryptor_is_flightbox_file(encryptor) && !wa_cryptainer_encryptor_is_offloaded(encryptor));
    WA_CHECK(wa_cryptainer_encryptor_get_cryptainer_suffix(encryptor) ==
             wa_document_format_get_cryptainer_suffix(WA_DOCUMENT_FORMAT_BUILD_DEFAULT));
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_test_memory_sink_initialize(&payload_sink);
    WA_REQUIRE_STATUS(wa_cryptainer_encryptor_create_offloaded(device_profile, NULL, &options, &payload_sink.sink,
                                                               &encryptor, NULL, 0),
                      WA_STATUS_OK);
    WA_CHECK(!wa_cryptainer_encryptor_is_flightbox_file(encryptor) && wa_cryptainer_encryptor_is_offloaded(encryptor));
    WA_CHECK(wa_cryptainer_encryptor_get_cryptainer_suffix(encryptor) ==
             wa_document_format_get_cryptainer_suffix(WA_DOCUMENT_FORMAT_BUILD_DEFAULT));
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_test_memory_sink_release(&payload_sink);
    WA_CHECK(!wa_cryptainer_encryptor_is_flightbox_file(NULL));
    WA_CHECK(wa_cryptainer_encryptor_get_cryptainer_suffix(NULL) == NULL);

    /* An explicit Extended JSON, an unknown format, missing hooks or arguments: invalid arguments, refused before any
     * random draw and any write */
    for (index = 0; index < 9; ++index) {
        wa_test_platform_t *refusing_platform = wa_test_platform_create(3u);
        wa_cryptainer_encryptor_options_t refused_options;
        wa_status_t status;
        encryptor = (wa_cryptainer_encryptor_t *)&refused_options; /* Must be reset to NULL */
        recording_destination_initialize(&destination);
        incomplete_sink = destination.sink;
        refused_options.platform_hooks = &refusing_platform->hooks;
        refused_options.document_format = WA_DOCUMENT_FORMAT_CBOR;
        switch (index) {
        case 0:
            refused_options.document_format = WA_DOCUMENT_FORMAT_JSON;
            break;
        case 1:
            refused_options.document_format = (wa_document_format_t)7;
            break;
        case 2:
            refused_options.platform_hooks = NULL;
            break;
        case 3:
            incomplete_sink.commit = NULL; /* A destination without a meaningful commit gives one doing nothing */
            break;
        case 4:
            incomplete_sink.write = NULL;
            break;
        default:
            break;
        }
        if (index == 5) {
            status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, NULL, &refused_options, NULL,
                                                                   &encryptor, NULL, 0);
        } else if (index == 6) {
            status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, NULL, NULL, &incomplete_sink,
                                                                   &encryptor, NULL, 0);
        } else if (index == 7) {
            status = wa_cryptainer_encryptor_create_flightbox_file(NULL, NULL, &refused_options, &incomplete_sink,
                                                                   &encryptor, NULL, 0);
        } else if (index == 8) {
            status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, NULL, &refused_options,
                                                                   &incomplete_sink, NULL, NULL, 0);
            encryptor = NULL;
        } else {
            status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, NULL, &refused_options,
                                                                   &incomplete_sink, &encryptor, NULL, 0);
        }
        WA_CHECK_STATUS(status, WA_STATUS_INVALID_ARGUMENT);
        WA_CHECK(encryptor == NULL);
        WA_CHECK_SIZE(refusing_platform->random_generator.call_count, 0);
        WA_CHECK_SIZE(destination.event_count, 0);
        WA_CHECK(wa_test_allocator_is_clean(&refusing_platform->allocator));
        recording_destination_release(&destination);
        wa_test_platform_destroy(refusing_platform);
    }
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

/* Task 3.1 (assumption D4) and the equivalence with the offloaded layout, over every valid sample profile, with and
 * without metadata */
static void test_head_is_the_reset_tail_for_every_sample(void)
{
    static const size_t chunk_lengths[] = {4096u, 4096u};
    wa_test_platform_t *platform = wa_test_platform_create(2u);
    uint8_t *payload = build_payload(10000u);
    wa_value_t *metadata;
    chunk_plan_t plan;
    size_t sample_index;
    size_t corpus_sample_count = 0;
    WA_REQUIRE(platform != NULL);
    metadata = build_sample_metadata(&platform->hooks);
    WA_REQUIRE(metadata != NULL);
    plan_chunks(&plan, payload, 10000u, chunk_lengths, 2);
    WA_CHECK_SIZE(plan.count, 3);
    for (sample_index = 0; sample_index < sizeof(wa_device_profile_samples) / sizeof(wa_device_profile_samples[0]);
         ++sample_index) {
        const wa_device_profile_sample_t *sample = &wa_device_profile_samples[sample_index];
        wa_device_profile_t *device_profile = NULL;
        char context[160];
        if (sample->expected_status != WA_STATUS_OK) {
            continue;
        }
        corpus_sample_count += strncmp(sample->name, "corpus_", 7) == 0 ? 1u : 0u;
        WA_REQUIRE_STATUS(wa_test_load_device_profile_sample(sample->name, &platform->hooks, &device_profile),
                          WA_STATUS_OK);
        snprintf(context, sizeof(context), "%s, seed 11", sample->name);
        run_and_check_against_offloaded(device_profile, NULL, 11u, &plan, context);
        snprintf(context, sizeof(context), "%s, seed 12, with metadata", sample->name);
        run_and_check_against_offloaded(device_profile, metadata, 12u, &plan, context);
        wa_device_profile_destroy(device_profile);
    }
    WA_CHECK(corpus_sample_count >= 8u);
    wa_value_destroy(metadata);
    free(payload);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

static void test_block_cipher_outputs(void)
{
    static const char *const algos[] = {"AES_CBC"};
    static const size_t chunk_lengths[] = {1u, 15u, 16u, 17u};
    wa_test_platform_t *platform = wa_test_platform_create(2u);
    uint8_t *payload = build_payload(49u);
    wa_device_profile_t *device_profile;
    flightbox_file_run_t *run = (flightbox_file_run_t *)calloc(1, sizeof(*run));
    offloaded_run_t *offloaded = (offloaded_run_t *)calloc(1, sizeof(*offloaded));
    parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
    chunk_plan_t plan;
    size_t call_index;
    WA_REQUIRE(platform != NULL && run != NULL && offloaded != NULL && parsed != NULL);
    device_profile = load_profile_with_payload_cipher_algos(&platform->hooks, algos, 1);
    WA_REQUIRE(device_profile != NULL);
    plan_chunks(&plan, payload, 49u, chunk_lengths, 4);
    WA_REQUIRE(run_flightbox_file(device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR, 5u, &plan, run));
    WA_REQUIRE(parse_flightbox_file(run->destination.bytes.bytes, run->destination.bytes.length, parsed));
    /* Four chunks of 16 bytes */
    WA_CHECK_SIZE(parsed->chunk_count, 4);
    for (call_index = 0; call_index < parsed->chunk_count; ++call_index) {
        WA_CHECK_SIZE(parsed->chunk_lengths[call_index], 16);
    }
    /* The call of 1 byte gives none, the next three one each */
    for (call_index = 0; call_index < 4; ++call_index) {
        static const size_t expected_chunk_counts[] = {0, 1, 1, 1};
        size_t chunk_count = 0;
        int is_valid = 0;
        size_t call_start = run->call_ends[call_index];
        (void)read_chunk_items(run->destination.bytes.bytes + call_start, run->call_ends[call_index + 1u] - call_start,
                               0, NULL, &chunk_count, &is_valid);
        WA_CHECK(is_valid);
        WA_CHECK_SIZE(chunk_count, expected_chunk_counts[call_index]);
    }
    /* The finalization writes the padding block, as a chunk of 16 bytes, then the tail */
    WA_REQUIRE(run->call_end_count == 6 && parsed->chunk_count == 4);
    WA_CHECK_SIZE(run->destination.bytes.bytes[run->call_ends[4]], 0x50);
    WA_CHECK_BYTES(run->destination.bytes.bytes + run->call_ends[4] + 1u, 16u,
                   run->destination.bytes.bytes + parsed->chunk_offsets[3], 16u);
    WA_REQUIRE(run_offloaded(device_profile, NULL, 5u, &plan, offloaded));
    check_against_offloaded(run, offloaded, "block cipher outputs");
    flightbox_file_run_release(run);
    offloaded_run_release(offloaded);
    parsed_flightbox_file_release(parsed);
    free(run);
    free(offloaded);
    free(parsed);
    free(payload);
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

/* Chunk calls of 0 to 64 bytes, then of pseudo-random sizes, through one or two layers of each payload cipher (the
 * processing slice size is a build constant of this port: WA_PAYLOAD_PROCESSING_SLICE_SIZE) */
static void test_every_layer_combination_and_chunk_size_gives_one_chunk_per_call(void)
{
    static const char *const algos[] = {"AES_CBC", "AES_EAX", "CHACHA20_POLY1305"};
    wa_test_platform_t *platform = wa_test_platform_create(2u);
    size_t chunk_lengths[65u + 40u];
    size_t chunk_length_count = 0;
    size_t payload_length = 0;
    uint64_t state = UINT64_C(0x2545f4914f6cdd1d);
    uint8_t *payload;
    chunk_plan_t plan;
    size_t combination_index;
    WA_REQUIRE(platform != NULL);
    for (chunk_length_count = 0; chunk_length_count <= 64u; ++chunk_length_count) {
        chunk_lengths[chunk_length_count] = chunk_length_count;
    }
    while (chunk_length_count < sizeof(chunk_lengths) / sizeof(chunk_lengths[0])) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        chunk_lengths[chunk_length_count++] = (size_t)(state % 9000u);
    }
    for (combination_index = 0; combination_index < chunk_length_count; ++combination_index) {
        payload_length += chunk_lengths[combination_index];
    }
    payload = build_payload(payload_length);
    plan_chunks(&plan, payload, payload_length, chunk_lengths, chunk_length_count);
    WA_CHECK_SIZE(plan.count, chunk_length_count);
    /* 3 single layers, then 9 pairs */
    for (combination_index = 0; combination_index < 12u; ++combination_index) {
        const char *combination[2];
        size_t layer_count = combination_index < 3u ? 1u : 2u;
        wa_device_profile_t *device_profile;
        char context[96];
        if (combination_index < 3u) {
            combination[0] = algos[combination_index];
            combination[1] = NULL;
        } else {
            combination[0] = algos[(combination_index - 3u) / 3u];
            combination[1] = algos[(combination_index - 3u) % 3u];
        }
        device_profile = load_profile_with_payload_cipher_algos(&platform->hooks, combination, layer_count);
        WA_REQUIRE(device_profile != NULL);
        snprintf(context, sizeof(context), "layers %s %s", combination[0],
                 combination[1] == NULL ? "" : combination[1]);
        run_and_check_against_offloaded(device_profile, NULL, 21u, &plan, context);
        wa_device_profile_destroy(device_profile);
    }
    free(payload);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

/* Run a flightbox file over 10000 bytes in chunks of 4096 bytes, with the "nested_all_layer_kinds" profile, into a
 * destination; returns the status of the first failed call (or OK) and the status of the following calls */
static void record_nested_all_layer_kinds(uint64_t seed, recording_destination_t *destination,
                                          wa_status_t *creation_status_out, wa_status_t chunk_statuses_out[3],
                                          wa_status_t *finalization_status_out, size_t *random_call_count_out)
{
    static const size_t chunk_lengths[] = {4096u, 4096u};
    wa_test_platform_t *platform = wa_test_platform_create(seed);
    uint8_t *payload = build_payload(10000u);
    wa_device_profile_t *device_profile = NULL;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    chunk_plan_t plan;
    size_t index;
    plan_chunks(&plan, payload, 10000u, chunk_lengths, 2);
    *finalization_status_out = WA_STATUS_INTERNAL_ERROR;
    for (index = 0; index < 3; ++index) {
        chunk_statuses_out[index] = WA_STATUS_INTERNAL_ERROR;
    }
    *creation_status_out =
        wa_test_load_device_profile_sample("nested_all_layer_kinds", &platform->hooks, &device_profile);
    if (*creation_status_out == WA_STATUS_OK) {
        *creation_status_out =
            create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR, destination, &encryptor);
    }
    if (*creation_status_out == WA_STATUS_OK) {
        for (index = 0; index < plan.count && index < 3u; ++index) {
            chunk_statuses_out[index] =
                wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + plan.offsets[index], plan.lengths[index]);
        }
        *finalization_status_out = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
        if (*finalization_status_out != WA_STATUS_OK) {
            /* A failed encryptor, its finalization included, refuses every later call, writing nothing */
            WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload, 16u), WA_STATUS_WRONG_STATE);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_finalize_cryptainer(encryptor), WA_STATUS_WRONG_STATE);
        }
    } else {
        WA_CHECK(encryptor == NULL);
    }
    if (random_call_count_out != NULL) {
        *random_call_count_out = platform->random_generator.call_count;
    }
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_device_profile_destroy(device_profile);
    free(payload);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
    wa_test_platform_destroy(platform);
}

static void test_destination_events_of_a_recording(void)
{
    recording_destination_t destination;
    parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
    wa_status_t creation_status;
    wa_status_t chunk_statuses[3];
    wa_status_t finalization_status;
    size_t first_commit_index;
    WA_REQUIRE(parsed != NULL);
    recording_destination_initialize(&destination);
    record_nested_all_layer_kinds(8u, &destination, &creation_status, chunk_statuses, &finalization_status, NULL);
    WA_REQUIRE_STATUS(creation_status, WA_STATUS_OK);
    WA_CHECK(chunk_statuses[0] == WA_STATUS_OK && chunk_statuses[1] == WA_STATUS_OK &&
             chunk_statuses[2] == WA_STATUS_OK);
    WA_CHECK_STATUS(finalization_status, WA_STATUS_OK);
    WA_REQUIRE(parse_flightbox_file(destination.bytes.bytes, destination.bytes.length, parsed));
    first_commit_index = get_first_commit_index(&destination);
    WA_REQUIRE(first_commit_index != WA_TEST_NO_FAILURE);
    /* Label and head, then a commit */
    WA_CHECK_SIZE(destination.events[first_commit_index].offset, sizeof(expected_label) + parsed->head_length);
    /* One commit after the head, one after the tail, which is the last event */
    WA_CHECK_SIZE(destination.commit_count, 2);
    WA_CHECK(destination.events[destination.event_count - 1u].is_commit);
    WA_CHECK(parsed->has_tail);
    /* AES_EAX then CHACHA20_POLY1305: stream ciphers, whose finalization outputs no ciphertext, hence no chunk */
    WA_CHECK_SIZE(parsed->chunk_count, 3);
    parsed_flightbox_file_release(parsed);
    free(parsed);
    recording_destination_release(&destination);
}

static void test_head_committed_before_the_creation_returns(void)
{
    wa_test_platform_t *platform = wa_test_platform_create(8u);
    wa_device_profile_t *device_profile = NULL;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    recording_destination_t destination;
    parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
    WA_REQUIRE(platform != NULL && parsed != NULL);
    recording_destination_initialize(&destination);
    WA_REQUIRE_STATUS(
        wa_test_load_device_profile_sample("corpus_2026_current_01", &platform->hooks, &device_profile),
        WA_STATUS_OK);
    WA_REQUIRE_STATUS(
        create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_BUILD_DEFAULT, &destination,
                              &encryptor),
        WA_STATUS_OK);
    WA_CHECK(destination.event_count > 0 && destination.events[destination.event_count - 1u].is_commit);
    WA_CHECK_SIZE(destination.commit_count, 1);
    /* Destroyed without finalization: no tail, nothing more written */
    wa_cryptainer_encryptor_destroy(encryptor);
    WA_CHECK_SIZE(destination.commit_count, 1);
    WA_CHECK(parse_flightbox_file(destination.bytes.bytes, destination.bytes.length, parsed));
    WA_CHECK(parsed->chunk_count == 0 && !parsed->has_tail);
    parsed_flightbox_file_release(parsed);
    free(parsed);
    recording_destination_release(&destination);
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

/* A failure at each write and commit of a recording: the call fails with WA_STATUS_SINK_WRITE_FAILURE, nothing is
 * written afterwards, and every later call fails with WA_STATUS_WRONG_STATE. Every other failure status of the
 * destination is reported as a sink write failure too. */
static void test_a_destination_failure_at_any_event_stops_the_recording(void)
{
    static const wa_status_t failure_statuses[] = {WA_STATUS_SINK_WRITE_FAILURE, WA_STATUS_INVALID_ARGUMENT};
    recording_destination_t reference;
    wa_status_t creation_status;
    wa_status_t chunk_statuses[3];
    wa_status_t finalization_status;
    size_t first_commit_index;
    size_t failing_event_index;
    size_t failure_status_index;
    recording_destination_initialize(&reference);
    record_nested_all_layer_kinds(9u, &reference, &creation_status, chunk_statuses, &finalization_status, NULL);
    WA_REQUIRE_STATUS(finalization_status, WA_STATUS_OK);
    first_commit_index = get_first_commit_index(&reference);
    WA_REQUIRE(first_commit_index != WA_TEST_NO_FAILURE && reference.event_count > first_commit_index + 4u);
    for (failure_status_index = 0; failure_status_index < 2u; ++failure_status_index) {
        for (failing_event_index = 0; failing_event_index < reference.event_count; ++failing_event_index) {
            recording_destination_t destination;
            char context[96];
            size_t chunk_index;
            int has_failed = 0;
            snprintf(context, sizeof(context), "failure %d at event %lu of %lu",
                     (int)failure_statuses[failure_status_index], (unsigned long)failing_event_index,
                     (unsigned long)reference.event_count);
            recording_destination_initialize(&destination);
            destination.failing_event_index = failing_event_index;
            destination.failure_status = failure_statuses[failure_status_index];
            record_nested_all_layer_kinds(9u, &destination, &creation_status, chunk_statuses, &finalization_status,
                                          NULL);
            if (creation_status != WA_STATUS_OK) {
                WA_CHECK_IN(context, failing_event_index <= first_commit_index);
                WA_CHECK_IN(context, creation_status == WA_STATUS_SINK_WRITE_FAILURE);
            } else {
                WA_CHECK_IN(context, failing_event_index > first_commit_index);
                for (chunk_index = 0; chunk_index < 3u; ++chunk_index) {
                    if (has_failed) {
                        WA_CHECK_IN(context, chunk_statuses[chunk_index] == WA_STATUS_WRONG_STATE);
                    } else if (chunk_statuses[chunk_index] != WA_STATUS_OK) {
                        WA_CHECK_IN(context, chunk_statuses[chunk_index] == WA_STATUS_SINK_WRITE_FAILURE);
                        has_failed = 1;
                    }
                }
                WA_CHECK_IN(context, finalization_status == (has_failed ? WA_STATUS_WRONG_STATE
                                                                        : WA_STATUS_SINK_WRITE_FAILURE));
            }
            WA_CHECK_IN(context, destination.event_count_after_failure == 0); /* Nothing after the failure */
            WA_CHECK_IN(context, events_are_prefix(&destination, &reference, failing_event_index));
            recording_destination_release(&destination);
        }
    }
    recording_destination_release(&reference);
}

static void test_commit_failure_at_creation(void)
{
    recording_destination_t destination;
    wa_status_t creation_status;
    wa_status_t chunk_statuses[3];
    wa_status_t finalization_status;
    recording_destination_initialize(&destination);
    destination.failing_commit_number = 1;
    destination.failure_status = WA_STATUS_OUT_OF_MEMORY; /* Any failure of a commit is a sink write failure */
    record_nested_all_layer_kinds(4u, &destination, &creation_status, chunk_statuses, &finalization_status, NULL);
    WA_CHECK_STATUS(creation_status, WA_STATUS_SINK_WRITE_FAILURE);
    WA_CHECK_SIZE(destination.event_count_after_failure, 0);
    WA_CHECK_SIZE(destination.commit_count, 0);
    recording_destination_release(&destination);

    /* The commit of the tail */
    recording_destination_initialize(&destination);
    destination.failing_commit_number = 2;
    record_nested_all_layer_kinds(4u, &destination, &creation_status, chunk_statuses, &finalization_status, NULL);
    WA_CHECK_STATUS(creation_status, WA_STATUS_OK);
    WA_CHECK_STATUS(finalization_status, WA_STATUS_SINK_WRITE_FAILURE);
    WA_CHECK_SIZE(destination.event_count_after_failure, 0);
    WA_CHECK_SIZE(destination.commit_count, 1);
    recording_destination_release(&destination);
}

static void test_destination_failing_mid_recording(void)
{
    static const size_t chunk_lengths[] = {1000u, 1000u, 1000u, 1000u, 1000u};
    uint8_t *payload = build_payload(5000u);
    chunk_plan_t plan;
    size_t third_chunk_index = 0;
    size_t run_index;
    plan_chunks(&plan, payload, 5000u, chunk_lengths, 5);
    /* The first run gives the index of the first event of the third chunk call, at which the second one fails */
    for (run_index = 0; run_index < 2u; ++run_index) {
        wa_test_platform_t *platform = wa_test_platform_create(10u);
        wa_device_profile_t *device_profile = NULL;
        wa_cryptainer_encryptor_t *encryptor = NULL;
        wa_test_memory_sink_t sink;
        recording_destination_t destination;
        wa_test_memory_sink_initialize(&sink);
        recording_destination_initialize(&destination);
        destination.failing_event_index = run_index == 0 ? WA_TEST_NO_FAILURE : third_chunk_index;
        WA_REQUIRE_STATUS(wa_test_load_device_profile_sample("corpus_2026_cbor_key_ciphertexts_03", &platform->hooks,
                                                             &device_profile),
                          WA_STATUS_OK);
        WA_REQUIRE_STATUS(
            create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR, &destination, &encryptor),
            WA_STATUS_OK);
        WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload, 1000u), WA_STATUS_OK);
        WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + 1000u, 1000u), WA_STATUS_OK);
        if (run_index == 0) {
            third_chunk_index = destination.event_count;
        } else {
            WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + 2000u, 1000u),
                            WA_STATUS_SINK_WRITE_FAILURE);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + 3000u, 1000u),
                            WA_STATUS_WRONG_STATE);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_finalize_cryptainer(encryptor), WA_STATUS_WRONG_STATE);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_write_cryptainer(encryptor, &sink.sink), WA_STATUS_WRONG_STATE);
            WA_CHECK_SIZE(destination.event_count_after_failure, 0);
            WA_CHECK_SIZE(destination.commit_count, 1);
            WA_CHECK_SIZE(sink.length, 0);
        }
        wa_cryptainer_encryptor_destroy(encryptor);
        WA_CHECK_SIZE(destination.event_count_after_failure, 0); /* The destruction writes nothing */
        wa_device_profile_destroy(device_profile);
        wa_test_memory_sink_release(&sink);
        recording_destination_release(&destination);
        WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
        WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
        wa_test_platform_destroy(platform);
    }
    free(payload);
}

/* An encryptor destroyed mid-recording writes nothing more; the bytes so far are a file without a tail, whose
 * ciphertext is a prefix of the offloaded ciphertext */
static void test_interrupted_recording(void)
{
    static const size_t chunk_lengths[] = {777u, 777u, 777u, 777u, 777u};
    static const size_t chunk_call_counts[] = {2u, 5u};
    wa_test_platform_t *profile_platform = wa_test_platform_create(2u);
    uint8_t *payload = build_payload(5u * 777u + 100u);
    wa_device_profile_t *device_profile = NULL;
    offloaded_run_t *offloaded = (offloaded_run_t *)calloc(1, sizeof(*offloaded));
    chunk_plan_t plan;
    size_t count_index;
    WA_REQUIRE(profile_platform != NULL && offloaded != NULL);
    WA_REQUIRE_STATUS(wa_test_load_device_profile_sample("corpus_2026_cbor_key_ciphertexts_05",
                                                         &profile_platform->hooks, &device_profile),
                      WA_STATUS_OK);
    plan_chunks(&plan, payload, 5u * 777u + 100u, chunk_lengths, 5);
    WA_REQUIRE(run_offloaded(device_profile, NULL, 13u, &plan, offloaded));
    for (count_index = 0; count_index < 2u; ++count_index) {
        wa_test_platform_t *platform = wa_test_platform_create(13u);
        wa_cryptainer_encryptor_t *encryptor = NULL;
        recording_destination_t destination;
        parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
        size_t event_count;
        size_t index;
        WA_REQUIRE(platform != NULL && parsed != NULL);
        recording_destination_initialize(&destination);
        WA_REQUIRE_STATUS(
            create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR, &destination, &encryptor),
            WA_STATUS_OK);
        for (index = 0; index < chunk_call_counts[count_index]; ++index) {
            WA_CHECK_STATUS(
                wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + plan.offsets[index], plan.lengths[index]),
                WA_STATUS_OK);
        }
        event_count = destination.event_count;
        wa_cryptainer_encryptor_destroy(encryptor);
        WA_CHECK_SIZE(destination.event_count, event_count); /* The destruction itself writes nothing */
        WA_CHECK(parse_flightbox_file(destination.bytes.bytes, destination.bytes.length, parsed));
        WA_CHECK(!parsed->has_tail);
        WA_CHECK_SIZE(destination.commit_count, 1); /* Only the commit of the head */
        WA_CHECK(parsed->ciphertext.length > 0 && parsed->ciphertext.length <= offloaded->payload_ciphertext.length &&
                 memcmp(parsed->ciphertext.bytes, offloaded->payload_ciphertext.bytes, parsed->ciphertext.length) == 0);
        parsed_flightbox_file_release(parsed);
        free(parsed);
        recording_destination_release(&destination);
        WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
        WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
        wa_test_platform_destroy(platform);
    }
    offloaded_run_release(offloaded);
    free(offloaded);
    free(payload);
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&profile_platform->allocator));
    wa_test_platform_destroy(profile_platform);
}

static wa_value_t *build_blob_metadata(const wa_platform_hooks_t *platform_hooks, size_t blob_length)
{
    uint8_t *blob = (uint8_t *)malloc(blob_length);
    wa_value_t *metadata = NULL;
    wa_value_t *bytes = NULL;
    if (blob == NULL) {
        return NULL;
    }
    memset(blob, 0x5A, blob_length);
    if (wa_value_create_map(platform_hooks, &metadata) != WA_STATUS_OK ||
        wa_value_create_bytes(platform_hooks, blob, blob_length, &bytes) != WA_STATUS_OK ||
        wa_value_map_add_consuming(metadata, "blob", bytes) != WA_STATUS_OK) {
        wa_value_destroy(metadata);
        metadata = NULL;
    }
    free(blob);
    return metadata;
}

static void test_oversized_metadata_is_refused_before_any_write(void)
{
    static const char *const algos[] = {"AES_EAX"};
    static const size_t blob_lengths[] = {MAXIMUM_DOCUMENT_SIZE, (size_t)1u << 20};
    wa_test_platform_t *profile_platform = wa_test_platform_create(2u);
    wa_device_profile_t *device_profile;
    size_t length_index;
    WA_REQUIRE(profile_platform != NULL);
    device_profile = load_profile_with_payload_cipher_algos(&profile_platform->hooks, algos, 1);
    WA_REQUIRE(device_profile != NULL);
    for (length_index = 0; length_index < 2u; ++length_index) {
        wa_test_platform_t *platform = wa_test_platform_create(14u);
        wa_cryptainer_encryptor_t *encryptor = NULL;
        recording_destination_t destination;
        parsed_flightbox_file_t *parsed = (parsed_flightbox_file_t *)calloc(1, sizeof(*parsed));
        wa_value_t *metadata;
        WA_REQUIRE(platform != NULL && parsed != NULL);
        platform->allocator.check_secret_patterns = 0; /* Scanning blocks of 16 MiB is slow */
        metadata = build_blob_metadata(&platform->hooks, blob_lengths[length_index]);
        WA_REQUIRE(metadata != NULL);
        recording_destination_initialize(&destination);
        if (length_index == 0) {
            WA_CHECK_STATUS(create_flightbox_file(platform, device_profile, metadata, WA_DOCUMENT_FORMAT_CBOR,
                                                  &destination, &encryptor),
                            WA_STATUS_INVALID_PROFILE);
            WA_CHECK(encryptor == NULL);
            WA_CHECK_SIZE(destination.event_count, 0); /* The destination received no byte */
        } else {
            /* Under the limit, the same metadata gives a file */
            WA_CHECK_STATUS(create_flightbox_file(platform, device_profile, metadata, WA_DOCUMENT_FORMAT_CBOR,
                                                  &destination, &encryptor),
                            WA_STATUS_OK);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_finalize_cryptainer(encryptor), WA_STATUS_OK);
            WA_CHECK(parse_flightbox_file(destination.bytes.bytes, destination.bytes.length, parsed));
            WA_CHECK(parsed->head_length > blob_lengths[length_index] && parsed->has_tail);
            wa_cryptainer_encryptor_destroy(encryptor);
        }
        wa_value_destroy(metadata);
        parsed_flightbox_file_release(parsed);
        free(parsed);
        recording_destination_release(&destination);
        WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
        wa_test_platform_destroy(platform);
    }
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&profile_platform->allocator));
    wa_test_platform_destroy(profile_platform);
}

/* Peak library allocation (test allocator) of a flightbox file, from its creation to its destruction after the
 * finalization, into a destination keeping no byte */
static size_t measure_flightbox_file_peak(wa_test_platform_t *platform, const wa_device_profile_t *device_profile,
                                          const uint8_t *payload, size_t payload_length, size_t chunk_size)
{
    wa_cryptainer_encryptor_t *encryptor = NULL;
    recording_destination_t destination;
    size_t initial_live_bytes = platform->allocator.live_bytes;
    size_t offset = 0;
    wa_status_t status;
    recording_destination_initialize(&destination);
    destination.keeps_no_bytes = 1;
    platform->allocator.peak_live_bytes = initial_live_bytes;
    status = create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR, &destination, &encryptor);
    while (status == WA_STATUS_OK && offset < payload_length) {
        size_t length = payload_length - offset < chunk_size ? payload_length - offset : chunk_size;
        status = wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload + offset, length);
        offset += length;
    }
    if (status == WA_STATUS_OK) {
        status = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
    }
    wa_cryptainer_encryptor_destroy(encryptor);
    WA_CHECK_STATUS(status, WA_STATUS_OK);
    WA_CHECK_SIZE(destination.commit_count, 2);
    WA_CHECK(destination.total_length > payload_length);
    WA_CHECK_SIZE(platform->allocator.live_bytes, initial_live_bytes);
    recording_destination_release(&destination);
    return platform->allocator.peak_live_bytes - initial_live_bytes;
}

/* Task 3.3: the memory of a flightbox file encryptor does not depend on the payload length: 1 MiB and 64 MiB payloads
 * in 4 KiB chunks have the same peak allocation */
static void test_peak_allocation_does_not_depend_on_the_payload_length(void)
{
    /* Two payload layers each: AES_CBC then CHACHA20_POLY1305, and AES_EAX then CHACHA20_POLY1305 */
    static const char *const sample_names[] = {"corpus_2026_cbor_key_ciphertexts_05", "nested_all_layer_kinds"};
    static const size_t small_length = (size_t)1u << 20;
    static const size_t large_length = (size_t)64u << 20;
    static const size_t chunk_size = 4096u;
    wa_test_platform_t *platform = wa_test_platform_create(80u);
    uint8_t *payload = build_payload(large_length);
    size_t sample_index;
    WA_REQUIRE(platform != NULL);
    for (sample_index = 0; sample_index < 2u; ++sample_index) {
        wa_device_profile_t *device_profile = NULL;
        size_t small_peak;
        size_t large_peak;
        WA_REQUIRE_STATUS(
            wa_test_load_device_profile_sample(sample_names[sample_index], &platform->hooks, &device_profile),
            WA_STATUS_OK);
        small_peak = measure_flightbox_file_peak(platform, device_profile, payload, small_length, chunk_size);
        large_peak = measure_flightbox_file_peak(platform, device_profile, payload, large_length, chunk_size);
        printf("    %s: peak %lu bytes (1 MiB in 4 KiB chunks), %lu (64 MiB in 4 KiB chunks)\n",
               sample_names[sample_index], (unsigned long)small_peak, (unsigned long)large_peak);
        WA_CHECK(small_peak > 0);
        WA_CHECK_SIZE(large_peak, small_peak);
        wa_device_profile_destroy(device_profile);
    }
    free(payload);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

/* A test allocator wrapper knowing its live blocks, to look for the payload secrets in them */

#define LIVE_BLOCK_CAPACITY 4096u

typedef struct live_block_tracker {
    wa_test_allocator_t *allocator;
    void *blocks[LIVE_BLOCK_CAPACITY];
    size_t sizes[LIVE_BLOCK_CAPACITY];
    size_t count;
    int has_overflowed;
} live_block_tracker_t;

static void *allocate_tracked(void *allocator_context, size_t size)
{
    live_block_tracker_t *tracker = (live_block_tracker_t *)allocator_context;
    void *block = wa_test_allocate(tracker->allocator, size);
    if (block != NULL) {
        if (tracker->count < LIVE_BLOCK_CAPACITY) {
            tracker->blocks[tracker->count] = block;
            tracker->sizes[tracker->count] = size;
            tracker->count++;
        } else {
            tracker->has_overflowed = 1;
        }
    }
    return block;
}

static void release_tracked(void *allocator_context, void *pointer, size_t size)
{
    live_block_tracker_t *tracker = (live_block_tracker_t *)allocator_context;
    size_t index;
    for (index = 0; index < tracker->count; ++index) {
        if (tracker->blocks[index] == pointer) {
            tracker->count--;
            tracker->blocks[index] = tracker->blocks[tracker->count];
            tracker->sizes[index] = tracker->sizes[tracker->count];
            break;
        }
    }
    wa_test_release(tracker->allocator, pointer, size);
}

static size_t count_live_blocks_with_secrets(const live_block_tracker_t *tracker)
{
    size_t block_count = 0;
    size_t index;
    for (index = 0; index < tracker->count; ++index) {
        const uint8_t *block = (const uint8_t *)tracker->blocks[index];
        size_t pattern_index;
        int is_found = 0;
        for (pattern_index = 0; !is_found && pattern_index < tracker->allocator->secret_pattern_count;
             ++pattern_index) {
            size_t position;
            for (position = 0; !is_found && position + WA_TEST_SECRET_PATTERN_LENGTH <= tracker->sizes[index];
                 ++position) {
                is_found = memcmp(block + position, tracker->allocator->secret_patterns[pattern_index],
                                  WA_TEST_SECRET_PATTERN_LENGTH) == 0;
            }
        }
        block_count += is_found ? 1u : 0u;
    }
    return block_count;
}

/* Task 3.3: once finalized, or failed on a write or a commit of the destination, a flightbox file encryptor keeps no
 * payload secret in memory, although it is still alive; every released block was wiped */
static void test_payload_secrets_are_wiped(void)
{
    static const char *const profile_names[] = {"minimal_rsa_authenticator", "nested_all_layer_kinds"};
    size_t profile_index;
    size_t scenario_index;
    for (profile_index = 0; profile_index < 2u; ++profile_index) {
        /* Scenarios: finalized, failed chunk (write), failed finalization (commit of the tail) */
        for (scenario_index = 0; scenario_index < 3u; ++scenario_index) {
            wa_test_platform_t *platform = wa_test_platform_create(84u + scenario_index);
            live_block_tracker_t *tracker = (live_block_tracker_t *)calloc(1, sizeof(*tracker));
            wa_device_profile_t *device_profile = NULL;
            wa_cryptainer_encryptor_t *encryptor = NULL;
            recording_destination_t destination;
            uint8_t *payload = build_payload(5000u);
            WA_REQUIRE(platform != NULL && tracker != NULL);
            tracker->allocator = &platform->allocator;
            platform->hooks.allocate = allocate_tracked;
            platform->hooks.release = release_tracked;
            platform->hooks.allocator_context = tracker;
            recording_destination_initialize(&destination);
            WA_REQUIRE_STATUS(
                wa_test_load_device_profile_sample(profile_names[profile_index], &platform->hooks, &device_profile),
                WA_STATUS_OK);
            WA_REQUIRE_STATUS(create_flightbox_file(platform, device_profile, NULL, WA_DOCUMENT_FORMAT_CBOR,
                                                    &destination, &encryptor),
                              WA_STATUS_OK);
            WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload, 100), WA_STATUS_OK);
            /* While streaming, the payload symkeys and the cipher contexts are there */
            WA_CHECK(count_live_blocks_with_secrets(tracker) >= 1u);
            switch (scenario_index) {
            case 0:
                WA_CHECK_STATUS(wa_cryptainer_encryptor_finalize_cryptainer(encryptor), WA_STATUS_OK);
                break;
            case 1:
                destination.failing_event_index = destination.event_count;
                WA_CHECK_STATUS(wa_cryptainer_encryptor_encrypt_chunk(encryptor, payload, 5000u),
                                WA_STATUS_SINK_WRITE_FAILURE);
                break;
            default:
                destination.failing_commit_number = 2;
                WA_CHECK_STATUS(wa_cryptainer_encryptor_finalize_cryptainer(encryptor), WA_STATUS_SINK_WRITE_FAILURE);
                break;
            }
            check_flightbox_file_suffix(encryptor); /* Also once failed */
            WA_CHECK_SIZE(count_live_blocks_with_secrets(tracker), 0);
            WA_CHECK(!tracker->has_overflowed);
            WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
            wa_cryptainer_encryptor_destroy(encryptor);
            wa_device_profile_destroy(device_profile);
            recording_destination_release(&destination);
            free(payload);
            WA_CHECK_SIZE(tracker->count, 0);
            WA_CHECK_SIZE(platform->allocator.unwiped_secret_release_count, 0);
            WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
            platform->hooks.allocator_context = &platform->allocator;
            wa_test_platform_destroy(platform);
            free(tracker);
        }
    }
}

/* Task 3.2: chunk headers in their shortest form, the tail size, and the check of the length that each header
 * announces (an internal error, never a malformed file) */
static void test_chunk_framing(void)
{
    static const struct {
        uint64_t length;
        const char *header_hex;
    } headers[] = {{1u, "41"},
                   {23u, "57"},
                   {24u, "5818"},
                   {255u, "58ff"},
                   {256u, "590100"},
                   {65535u, "59ffff"},
                   {65536u, "5a00010000"},
                   {UINT64_C(0xFFFFFFFF), "5affffffff"},
                   {UINT64_C(0x100000000), "5b0000000100000000"}};
    uint8_t header[WA_FLIGHTBOX_FILE_MAXIMUM_CHUNK_HEADER_SIZE];
    wa_symkey_t symkeys[3];
    wa_flightbox_file_writer_t writer;
    recording_destination_t destination;
    wa_output_sink_t content_sink;
    size_t index;
    WA_CHECK_BYTES(wa_flightbox_file_label, WA_FLIGHTBOX_FILE_LABEL_SIZE, expected_label, sizeof(expected_label));
    WA_CHECK_SIZE(WA_FLIGHTBOX_FILE_MAXIMUM_DOCUMENT_SIZE, MAXIMUM_DOCUMENT_SIZE);
    WA_CHECK_SIZE(wa_flightbox_file_encode_chunk_header(0, header), 0); /* Never written */
    for (index = 0; index < sizeof(headers) / sizeof(headers[0]); ++index) {
        size_t header_length = wa_flightbox_file_encode_chunk_header(headers[index].length, header);
        WA_CHECK_HEX(header, header_length, headers[index].header_hex);
    }
    memset(symkeys, 0, sizeof(symkeys));
    symkeys[0].cipher_algo = WA_SYMMETRIC_CIPHER_AES_CBC;
    symkeys[1].cipher_algo = WA_SYMMETRIC_CIPHER_AES_EAX;
    symkeys[2].cipher_algo = WA_SYMMETRIC_CIPHER_CHACHA20_POLY1305;
    WA_CHECK_SIZE(wa_flightbox_file_get_tail_size(100u, symkeys, 1), 101u);
    WA_CHECK_SIZE(wa_flightbox_file_get_tail_size(100u, symkeys, 3), 143u);
    WA_CHECK_SIZE(wa_flightbox_file_get_tail_size((size_t)-10, symkeys, 3), (size_t)-1); /* Saturated */

    recording_destination_initialize(&destination);
    wa_flightbox_file_writer_initialize(&writer, &destination.sink);
    content_sink = wa_flightbox_file_writer_get_chunk_content_sink(&writer);
    /* Shorter than announced */
    WA_CHECK_STATUS(wa_flightbox_file_writer_begin_chunk(&writer, 4u), WA_STATUS_OK);
    WA_CHECK_STATUS(content_sink.write(content_sink.sink_context, (const uint8_t *)"abc", 3u), WA_STATUS_OK);
    WA_CHECK_STATUS(wa_flightbox_file_writer_end_chunk(&writer, WA_STATUS_OK), WA_STATUS_INTERNAL_ERROR);
    /* Longer than announced: the bytes beyond are not written */
    WA_CHECK_STATUS(wa_flightbox_file_writer_begin_chunk(&writer, 2u), WA_STATUS_OK);
    WA_CHECK_STATUS(content_sink.write(content_sink.sink_context, (const uint8_t *)"abc", 3u),
                    WA_STATUS_INTERNAL_ERROR);
    WA_CHECK_STATUS(wa_flightbox_file_writer_end_chunk(&writer, WA_STATUS_SINK_WRITE_FAILURE),
                    WA_STATUS_INTERNAL_ERROR);
    /* An empty chunk writes nothing */
    WA_CHECK_STATUS(wa_flightbox_file_writer_begin_chunk(&writer, 0u), WA_STATUS_OK);
    WA_CHECK_STATUS(wa_flightbox_file_writer_end_chunk(&writer, WA_STATUS_OK), WA_STATUS_OK);
    /* Exactly as announced */
    WA_CHECK_STATUS(wa_flightbox_file_writer_begin_chunk(&writer, 2u), WA_STATUS_OK);
    WA_CHECK_STATUS(content_sink.write(content_sink.sink_context, (const uint8_t *)"xy", 2u), WA_STATUS_OK);
    WA_CHECK_STATUS(wa_flightbox_file_writer_end_chunk(&writer, WA_STATUS_OK), WA_STATUS_OK);
    WA_CHECK_HEX(destination.bytes.bytes, destination.bytes.length, "4461626342" "427879");
    /* Out of memory of a buffer destination passes through; any other failure is a sink write failure, after which
     * nothing more reaches the destination */
    destination.failing_event_index = destination.event_count;
    destination.failure_status = WA_STATUS_OUT_OF_MEMORY;
    WA_CHECK_STATUS(wa_flightbox_file_writer_write(&writer, (const uint8_t *)"z", 1u), WA_STATUS_OUT_OF_MEMORY);
    WA_CHECK_STATUS(wa_flightbox_file_writer_write(&writer, (const uint8_t *)"z", 1u), WA_STATUS_SINK_WRITE_FAILURE);
    WA_CHECK_STATUS(wa_flightbox_file_writer_commit(&writer), WA_STATUS_SINK_WRITE_FAILURE);
    WA_CHECK_SIZE(destination.event_count_after_failure, 0);
    recording_destination_release(&destination);

    recording_destination_initialize(&destination);
    destination.failing_event_index = 0;
    destination.failure_status = WA_STATUS_INVALID_ARGUMENT;
    wa_flightbox_file_writer_initialize(&writer, &destination.sink);
    WA_CHECK_STATUS(wa_flightbox_file_writer_write(&writer, (const uint8_t *)"z", 1u), WA_STATUS_SINK_WRITE_FAILURE);
    recording_destination_release(&destination);
}

#else /* WA_DOCUMENT_FORMAT_CBOR_ENABLED */

/* A build without WA-CBOR writes no flightbox file: refused before any random draw and any write */
static void test_flightbox_files_need_wa_cbor(void)
{
    static const wa_document_format_t formats[] = {WA_DOCUMENT_FORMAT_BUILD_DEFAULT, WA_DOCUMENT_FORMAT_JSON,
                                                   WA_DOCUMENT_FORMAT_CBOR};
    wa_test_platform_t *platform = wa_test_platform_create(3u);
    wa_device_profile_t *device_profile = NULL;
    size_t index;
    WA_REQUIRE(platform != NULL);
    WA_CHECK_TEXT(WA_FLIGHTBOX_FILE_SUFFIX, strlen(WA_FLIGHTBOX_FILE_SUFFIX), ".flightbox");
    WA_CHECK_TEXT(WA_TEMPORARY_FILE_SUFFIX, strlen(WA_TEMPORARY_FILE_SUFFIX), "~");
    WA_REQUIRE_STATUS(wa_test_load_device_profile_sample("minimal_rsa_authenticator", &platform->hooks,
                                                         &device_profile),
                      WA_STATUS_OK);
    for (index = 0; index < sizeof(formats) / sizeof(formats[0]); ++index) {
        wa_cryptainer_encryptor_t *encryptor = NULL;
        recording_destination_t destination;
        recording_destination_initialize(&destination);
        WA_CHECK_STATUS(
            create_flightbox_file(platform, device_profile, NULL, formats[index], &destination, &encryptor),
            WA_STATUS_UNSUPPORTED_FEATURE);
        WA_CHECK(encryptor == NULL);
        WA_CHECK_SIZE(destination.event_count, 0);
        recording_destination_release(&destination);
    }
    WA_CHECK_SIZE(platform->random_generator.call_count, 0);
    WA_CHECK(!wa_cryptainer_encryptor_is_flightbox_file(NULL));
    WA_CHECK(wa_cryptainer_encryptor_get_cryptainer_suffix(NULL) == NULL);
    wa_device_profile_destroy(device_profile);
    WA_CHECK(wa_test_allocator_is_clean(&platform->allocator));
    wa_test_platform_destroy(platform);
}

#endif /* WA_DOCUMENT_FORMAT_CBOR_ENABLED */

int main(void)
{
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    WA_RUN_TEST(test_constants_and_options_of_flightbox_files);
    WA_RUN_TEST(test_chunk_framing);
    WA_RUN_TEST(test_head_is_the_reset_tail_for_every_sample);
    WA_RUN_TEST(test_block_cipher_outputs);
    WA_RUN_TEST(test_every_layer_combination_and_chunk_size_gives_one_chunk_per_call);
    WA_RUN_TEST(test_destination_events_of_a_recording);
    WA_RUN_TEST(test_head_committed_before_the_creation_returns);
    WA_RUN_TEST(test_a_destination_failure_at_any_event_stops_the_recording);
    WA_RUN_TEST(test_commit_failure_at_creation);
    WA_RUN_TEST(test_destination_failing_mid_recording);
    WA_RUN_TEST(test_interrupted_recording);
    WA_RUN_TEST(test_oversized_metadata_is_refused_before_any_write);
    WA_RUN_TEST(test_peak_allocation_does_not_depend_on_the_payload_length);
    WA_RUN_TEST(test_payload_secrets_are_wiped);
#else
    WA_RUN_TEST(test_flightbox_files_need_wa_cbor);
#endif
    return wa_test_finish();
}
