/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Framing of flightbox files (docs/specifications/flightbox_file_format.md, sections 1 to 4 and 11.1), in builds with
 * WA-CBOR: the label, the chunk items with their header first in its shortest form, the check of the length that each
 * header announces (in release builds too), the two commits, and the sizes of the documents.
 *
 * The writer stands between the encryptor and the caller's wa_flightbox_file_sink_t. It refuses every write after a
 * failure of the sink, so that nothing more reaches the destination. */

#ifndef WA_FLIGHTBOX_FILE_FRAMING_H
#define WA_FLIGHTBOX_FILE_FRAMING_H

#include <stddef.h>
#include <stdint.h>

#include "primitives/wa_symmetric_key_generation.h"
#include "wa_flightbox/wa_platform_hooks.h"
#include "wa_flightbox/wa_status_codes.h"
#include "wa_flightbox/wa_value_tree.h"

/* The CBOR sequence label of RFC 9277 (section 2): tag 55800, around the tag 0x57414353 ("WACS"), around the byte
 * string "BOR" */
#define WA_FLIGHTBOX_FILE_LABEL_SIZE 12u
extern const uint8_t wa_flightbox_file_label[WA_FLIGHTBOX_FILE_LABEL_SIZE];

/* The largest encoded size of a head or a tail (section 3) */
#define WA_FLIGHTBOX_FILE_MAXIMUM_DOCUMENT_SIZE 16777216ul

/* The longest header of a chunk item: 0x5B and an 8-byte length */
#define WA_FLIGHTBOX_FILE_MAXIMUM_CHUNK_HEADER_SIZE 9u

/* Write the header of a chunk item of `content_length` bytes, in its shortest form, into `header`; returns its length,
 * 0 for an empty chunk, which writers never write (section 4). */
size_t wa_flightbox_file_encode_chunk_header(uint64_t content_length,
                                             uint8_t header[WA_FLIGHTBOX_FILE_MAXIMUM_CHUNK_HEADER_SIZE]);

/* The encoded size of the tail of a cryptainer whose head has `head_size` bytes (section 11.1): STARTED becomes
 * FINISHED (1 byte more), and the payload_macs of each payload cipher layer goes from null to {} (same size) for
 * AES_CBC, or to {"tag": <16 bytes>} (21 bytes more) for the other algorithms. The writers of the ports write no
 * signature, so no other late field changes. Saturates at SIZE_MAX. */
size_t wa_flightbox_file_get_tail_size(size_t head_size, const wa_symkey_t *payload_symkeys,
                                       size_t payload_layer_count);

/* The encoded size of a tree in deterministic WA-CBOR, through a sink which only counts (saturating at SIZE_MAX) */
wa_status_t wa_flightbox_file_get_document_size(const wa_value_t *tree, size_t *size_out);

typedef struct wa_flightbox_file_writer {
    wa_flightbox_file_sink_t destination;
    size_t remaining_chunk_length;  /* Bytes of the current chunk still to come, as announced by its header */
    int has_overflowed;             /* More bytes than announced were offered for the current chunk */
    int has_failed;                 /* The destination failed: nothing more is written to it */
} wa_flightbox_file_writer_t;

void wa_flightbox_file_writer_initialize(wa_flightbox_file_writer_t *writer,
                                         const wa_flightbox_file_sink_t *destination);

/* Write bytes to the destination: WA_STATUS_OK, WA_STATUS_OUT_OF_MEMORY passed through (a buffer destination), or
 * WA_STATUS_SINK_WRITE_FAILURE for any other failure, after which nothing more is written */
wa_status_t wa_flightbox_file_writer_write(wa_flightbox_file_writer_t *writer, const uint8_t *bytes, size_t length);

/* Request a commit: any failure gives WA_STATUS_SINK_WRITE_FAILURE, after which nothing more is written */
wa_status_t wa_flightbox_file_writer_commit(wa_flightbox_file_writer_t *writer);

/* A sink writing to the destination through wa_flightbox_file_writer_write() (documents) */
wa_output_sink_t wa_flightbox_file_writer_get_document_sink(wa_flightbox_file_writer_t *writer);

/* A sink for the content of the current chunk item, which refuses the bytes beyond the length its header announced */
wa_output_sink_t wa_flightbox_file_writer_get_chunk_content_sink(wa_flightbox_file_writer_t *writer);

/* Start a chunk item of `content_length` bytes: its header is written, nothing for an empty chunk */
wa_status_t wa_flightbox_file_writer_begin_chunk(wa_flightbox_file_writer_t *writer, size_t content_length);

/* End the current chunk item: the status of the encryption which wrote its content, turned into
 * WA_STATUS_INTERNAL_ERROR when the content was not of the announced length */
wa_status_t wa_flightbox_file_writer_end_chunk(wa_flightbox_file_writer_t *writer, wa_status_t encryption_status);

#endif /* WA_FLIGHTBOX_FILE_FRAMING_H */
