/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Section 11.1 of docs/specifications/flightbox_file_format.md. Compiled in builds with WA-CBOR only. */

#include "core/wa_flightbox_file_framing.h"

#include "encoding/wa_document_serialization.h"

const uint8_t wa_flightbox_file_label[WA_FLIGHTBOX_FILE_LABEL_SIZE] = {0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41,
                                                                      0x43, 0x53, 0x43, 0x42, 0x4F, 0x52};

/* Major type 2 (byte string), in the initial byte */
#define WA_CBOR_MAJOR_TYPE_BYTES 0x40u

/* {"tag": <16 bytes>} is A1 63 74 61 67 50 <16 bytes>, replacing the null F6 */
#define WA_TAGGED_PAYLOAD_MACS_EXTRA_SIZE (6u + WA_SYMMETRIC_TAG_SIZE - 1u)

size_t wa_flightbox_file_encode_chunk_header(uint64_t content_length,
                                             uint8_t header[WA_FLIGHTBOX_FILE_MAXIMUM_CHUNK_HEADER_SIZE])
{
    size_t argument_length;
    size_t index;
    if (content_length == 0) {
        return 0;
    }
    if (content_length <= 23u) {
        header[0] = (uint8_t)(WA_CBOR_MAJOR_TYPE_BYTES | content_length);
        return 1;
    }
    if (content_length <= 0xFFu) {
        header[0] = WA_CBOR_MAJOR_TYPE_BYTES | 24u;
        argument_length = 1;
    } else if (content_length <= 0xFFFFu) {
        header[0] = WA_CBOR_MAJOR_TYPE_BYTES | 25u;
        argument_length = 2;
    } else if (content_length <= 0xFFFFFFFFu) {
        header[0] = WA_CBOR_MAJOR_TYPE_BYTES | 26u;
        argument_length = 4;
    } else {
        header[0] = WA_CBOR_MAJOR_TYPE_BYTES | 27u;
        argument_length = 8;
    }
    /* Big-endian argument */
    for (index = 0; index < argument_length; ++index) {
        header[argument_length - index] = (uint8_t)(content_length >> (8u * index));
    }
    return argument_length + 1u;
}

static size_t wa_add_saturating(size_t a, size_t b)
{
    return a + b < a ? (size_t)-1 : a + b;
}

size_t wa_flightbox_file_get_tail_size(size_t head_size, const wa_symkey_t *payload_symkeys,
                                       size_t payload_layer_count)
{
    size_t tail_size = wa_add_saturating(head_size, 1u);
    size_t layer_index;
    for (layer_index = 0; layer_index < payload_layer_count; ++layer_index) {
        if (payload_symkeys[layer_index].cipher_algo != WA_SYMMETRIC_CIPHER_AES_CBC) {
            tail_size = wa_add_saturating(tail_size, WA_TAGGED_PAYLOAD_MACS_EXTRA_SIZE);
        }
    }
    return tail_size;
}

static wa_status_t wa_count_bytes(void *sink_context, const uint8_t *bytes, size_t length)
{
    size_t *byte_count = (size_t *)sink_context;
    (void)bytes;
    *byte_count = wa_add_saturating(*byte_count, length);
    return WA_STATUS_OK;
}

wa_status_t wa_flightbox_file_get_document_size(const wa_value_t *tree, size_t *size_out)
{
    wa_output_sink_t counting_sink;
    *size_out = 0;
    counting_sink.write = wa_count_bytes;
    counting_sink.sink_context = size_out;
    return wa_document_serialize_to_sink(tree, WA_DOCUMENT_FORMAT_CBOR, &counting_sink);
}

void wa_flightbox_file_writer_initialize(wa_flightbox_file_writer_t *writer,
                                         const wa_flightbox_file_sink_t *destination)
{
    writer->destination = *destination;
    writer->remaining_chunk_length = 0;
    writer->has_overflowed = 0;
    writer->has_failed = 0;
}

wa_status_t wa_flightbox_file_writer_write(wa_flightbox_file_writer_t *writer, const uint8_t *bytes, size_t length)
{
    wa_status_t status;
    if (writer->has_failed) {
        return WA_STATUS_SINK_WRITE_FAILURE;
    }
    if (length == 0) {
        return WA_STATUS_OK;
    }
    status = writer->destination.write(writer->destination.sink_context, bytes, length);
    if (status == WA_STATUS_OK) {
        return WA_STATUS_OK;
    }
    writer->has_failed = 1;
    /* Keep allocator failures of buffer destinations recognizable, as wa_buffered_sink_writer does */
    return status == WA_STATUS_OUT_OF_MEMORY ? status : WA_STATUS_SINK_WRITE_FAILURE;
}

wa_status_t wa_flightbox_file_writer_commit(wa_flightbox_file_writer_t *writer)
{
    if (writer->has_failed) {
        return WA_STATUS_SINK_WRITE_FAILURE;
    }
    if (writer->destination.commit(writer->destination.sink_context) != WA_STATUS_OK) {
        writer->has_failed = 1;
        return WA_STATUS_SINK_WRITE_FAILURE; /* A failed commit is a failed write */
    }
    return WA_STATUS_OK;
}

static wa_status_t wa_write_document_bytes(void *sink_context, const uint8_t *bytes, size_t length)
{
    return wa_flightbox_file_writer_write((wa_flightbox_file_writer_t *)sink_context, bytes, length);
}

wa_output_sink_t wa_flightbox_file_writer_get_document_sink(wa_flightbox_file_writer_t *writer)
{
    wa_output_sink_t sink;
    sink.write = wa_write_document_bytes;
    sink.sink_context = writer;
    return sink;
}

static wa_status_t wa_write_chunk_content(void *sink_context, const uint8_t *bytes, size_t length)
{
    wa_flightbox_file_writer_t *writer = (wa_flightbox_file_writer_t *)sink_context;
    if (length > writer->remaining_chunk_length) {
        writer->has_overflowed = 1; /* Not written: the item would not match its header */
        return WA_STATUS_INTERNAL_ERROR;
    }
    writer->remaining_chunk_length -= length;
    return wa_flightbox_file_writer_write(writer, bytes, length);
}

wa_output_sink_t wa_flightbox_file_writer_get_chunk_content_sink(wa_flightbox_file_writer_t *writer)
{
    wa_output_sink_t sink;
    sink.write = wa_write_chunk_content;
    sink.sink_context = writer;
    return sink;
}

wa_status_t wa_flightbox_file_writer_begin_chunk(wa_flightbox_file_writer_t *writer, size_t content_length)
{
    uint8_t header[WA_FLIGHTBOX_FILE_MAXIMUM_CHUNK_HEADER_SIZE];
    size_t header_length = wa_flightbox_file_encode_chunk_header((uint64_t)content_length, header);
    writer->remaining_chunk_length = content_length;
    writer->has_overflowed = 0;
    return wa_flightbox_file_writer_write(writer, header, header_length);
}

wa_status_t wa_flightbox_file_writer_end_chunk(wa_flightbox_file_writer_t *writer, wa_status_t encryption_status)
{
    if (writer->has_overflowed) {
        return WA_STATUS_INTERNAL_ERROR;
    }
    if (encryption_status != WA_STATUS_OK) {
        return encryption_status;
    }
    if (writer->remaining_chunk_length != 0) {
        return WA_STATUS_INTERNAL_ERROR; /* Shorter than announced */
    }
    return WA_STATUS_OK;
}
