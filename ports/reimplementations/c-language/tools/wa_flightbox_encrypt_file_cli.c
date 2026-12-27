/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Host command-line tool: encrypt a file into a cryptainer with a device profile, like "flightbox encrypt" does
 * with a cryptoconf (output naming of design D14, spec section 9). The payload ciphertext is offloaded into
 * "<cryptainer file>.payload" unless --bundle is given; the payload file is written first and the cryptainer last,
 * so that a cryptainer never refers to a missing payload, and the files created are deleted on failure. Both are
 * written to "<output>.tmp-NNN" files, renamed to their final paths once complete, so that an interrupted run never
 * leaves a partial file there (no signal handler is installed): without --force, the renaming never replaces a
 * file, and an output appearing during the run is refused and kept; with --force, existing output files are only
 * replaced once their new versions are complete, and a replaced payload file is put back if its cryptainer cannot
 * be replaced too. Output files that are one of the input files are always refused. With --bundle, an existing "<cryptainer file>.payload" is refused as well, and
 * deleted with --force once the cryptainer is replaced: it would pass for the payload of the new cryptainer.
 * With --format flightbox, the library writes a flightbox file "<basename>.flightbox" as it encrypts (WA-CBOR
 * documents, docs/specifications/flightbox_file_format.md), into the temporary file "<flightbox file>~", created
 * exclusively at the first write and renamed once complete, without replacing an existing file unless --force is
 * given (CLI specification, sections 3.4 and 3.6). */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

#include "wa_flightbox/wa_flightbox.h"
#include "wa_host_platform_hooks.h"
#include "wa_tool_common.h"

#define WA_CLI_DEFAULT_CHUNK_SIZE (1024u * 1024u)
#define WA_CLI_MAXIMUM_CHUNK_SIZE (1024u * 1024u * 1024u)
#define WA_CLI_ERROR_LOCATION_SIZE 256u

typedef struct wa_cli_arguments {
    const char *input_path;
    const char *profile_path;
    const char *metadata_path;   /* NULL: no metadata */
    const char *output_basename; /* NULL: the input path */
    wa_document_format_t document_format; /* WA_DOCUMENT_FORMAT_CBOR for a flightbox file */
    int is_flightbox_file;                /* --format flightbox */
    int is_bundle;
    int is_forced;
    size_t chunk_size;
} wa_cli_arguments_t;

static void wa_cli_print_usage(FILE *stream)
{
    fprintf(stream,
            "Usage: wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE\n"
            "\n"
            "Encrypt INPUT_FILE (or '-' for stdin) into a cryptainer, with a WA-CBOR device profile.\n"
            "\n"
            "Options:\n"
            "  -p, --profile FILE          device profile (WA-CBOR), required\n"
            "  -o, --output-basename NAME  basename of the output files (default: INPUT_FILE); a trailing\n"
            "                              .crypt, .crypt.json, .crypt.cbor or .flightbox suffix, in any case,\n"
            "                              is stripped\n"
            "  -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)\n"
            "  --format json|cbor|flightbox\n"
            "                              cryptainer format, also used for its key ciphertexts (default: %s);\n"
            "                              flightbox writes a flightbox file, <basename>.flightbox, holding a\n"
            "                              WA-CBOR cryptainer and its payload ciphertext\n"
            "  --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded\n"
            "                              into <cryptainer file>.payload, which must not exist with --bundle);\n"
            "                              no effect with --format flightbox\n"
            "  --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: %u)\n"
            "  --force                     replace existing output files, once the new ones are complete (with\n"
            "                              --bundle, delete an existing <cryptainer file>.payload; with\n"
            "                              --format flightbox, delete a leftover <flightbox file>~)\n"
            "  -h, --help                  show this help\n"
            "\n"
            "Formats of this build:%s%s%s\n",
            WA_DOCUMENT_FORMAT_JSON_ENABLED ? "json" : "cbor", (unsigned)WA_CLI_DEFAULT_CHUNK_SIZE,
            WA_DOCUMENT_FORMAT_JSON_ENABLED ? " json" : "", WA_DOCUMENT_FORMAT_CBOR_ENABLED ? " cbor" : "",
            WA_DOCUMENT_FORMAT_CBOR_ENABLED ? " flightbox" : "");
}

/* 0 on success, 1 on usage error, 2 for --help */
static int wa_cli_parse_arguments(int argument_count, char **arguments, wa_cli_arguments_t *parsed)
{
    int index;
    memset(parsed, 0, sizeof(*parsed));
    parsed->document_format = WA_DOCUMENT_FORMAT_BUILD_DEFAULT;
    parsed->chunk_size = WA_CLI_DEFAULT_CHUNK_SIZE;
    for (index = 1; index < argument_count; ++index) {
        const char *argument = arguments[index];
        const char *value = index + 1 < argument_count ? arguments[index + 1] : NULL;
        if (strcmp(argument, "-h") == 0 || strcmp(argument, "--help") == 0) {
            return 2;
        } else if (strcmp(argument, "--bundle") == 0) {
            parsed->is_bundle = 1;
        } else if (strcmp(argument, "--force") == 0) {
            parsed->is_forced = 1;
        } else if (strcmp(argument, "-p") == 0 || strcmp(argument, "--profile") == 0 || strcmp(argument, "-o") == 0 ||
                   strcmp(argument, "--output-basename") == 0 || strcmp(argument, "-m") == 0 ||
                   strcmp(argument, "--metadata") == 0 || strcmp(argument, "--format") == 0 ||
                   strcmp(argument, "--chunk-size") == 0) {
            if (value == NULL) {
                fprintf(stderr, "Error: option %s needs a value\n", argument);
                return 1;
            }
            ++index;
            if (argument[1] == 'p' || strcmp(argument, "--profile") == 0) {
                parsed->profile_path = value;
            } else if (argument[1] == 'o' || strcmp(argument, "--output-basename") == 0) {
                parsed->output_basename = value;
            } else if (argument[1] == 'm' || strcmp(argument, "--metadata") == 0) {
                parsed->metadata_path = value;
            } else if (strcmp(argument, "--format") == 0) {
                /* A flightbox file holds WA-CBOR documents */
                parsed->is_flightbox_file = wa_tool_equals_ignoring_case(value, "flightbox");
                if (parsed->is_flightbox_file) {
                    parsed->document_format = WA_DOCUMENT_FORMAT_CBOR;
                } else if (!wa_tool_parse_document_format(value, &parsed->document_format)) {
                    fprintf(stderr, "Error: unknown format %s (json, cbor or flightbox)\n", value);
                    return 1;
                }
            } else {
                char *end = NULL;
                unsigned long chunk_size;
                errno = 0;
                /* Digits only: strtoul() would accept a sign (and wrap "-1" around) or leading spaces */
                chunk_size = value[0] >= '0' && value[0] <= '9' ? strtoul(value, &end, 10) : 0;
                if (end == NULL || *end != '\0' || chunk_size == 0 || errno == ERANGE ||
                    chunk_size > (unsigned long)WA_CLI_MAXIMUM_CHUNK_SIZE) {
                    fprintf(stderr, "Error: invalid chunk size %s\n", value);
                    return 1;
                }
                parsed->chunk_size = (size_t)chunk_size;
            }
        } else if (argument[0] == '-' && argument[1] != '\0') {
            fprintf(stderr, "Error: unknown option %s\n", argument);
            return 1;
        } else if (parsed->input_path == NULL) {
            parsed->input_path = argument;
        } else {
            fprintf(stderr, "Error: unexpected argument %s\n", argument);
            return 1;
        }
    }
    if (parsed->input_path == NULL || parsed->profile_path == NULL) {
        fprintf(stderr, "Error: an input file and a profile (-p) are required\n");
        return 1;
    }
    if ((strcmp(parsed->input_path, "-") == 0) + (strcmp(parsed->profile_path, "-") == 0) +
            (parsed->metadata_path != NULL && strcmp(parsed->metadata_path, "-") == 0) >
        1) {
        fprintf(stderr, "Error: stdin ('-') can only be one of the input file, the profile and the metadata\n");
        return 1;
    }
    if (strcmp(parsed->input_path, "-") == 0 && parsed->output_basename == NULL) {
        fprintf(stderr, "Error: an output basename (-o) is required when the input is stdin\n");
        return 1;
    }
    return 0;
}

static void wa_cli_print_status_error(const char *context, wa_status_t status, const char *location_or_null)
{
    fprintf(stderr, "Error: %s: %s [%s]", context, wa_status_get_description(status), wa_tool_get_status_name(status));
    if (location_or_null != NULL && location_or_null[0] != '\0') {
        fprintf(stderr, " at %s", location_or_null);
    }
    fprintf(stderr, "\n");
}

/* An output file, written to a new temporary file next to its final path ("<final path>.tmp-NNN"), renamed to it
 * only once complete: without --force, never replacing a file; with --force, replacing the existing file, which a
 * failure never loses. */
typedef struct wa_cli_output {
    const char *final_path;
    char *temporary_path; /* malloc()'d, until renamed to the final path */
    FILE *file;
    int is_created; /* the file at the write path was created by this run, and is deleted on failure */
} wa_cli_output_t;

static const char *wa_cli_output_get_write_path(const wa_cli_output_t *output)
{
    return output->temporary_path != NULL ? output->temporary_path : output->final_path;
}

static int wa_cli_output_open(wa_cli_output_t *output, int is_forced)
{
    output->file = wa_tool_open_temporary_output_file(output->final_path, is_forced, &output->temporary_path);
    if (output->file == NULL) {
        fprintf(stderr, "Error: cannot create %s (temporary file)\n", output->final_path);
        fprintf(stderr, "  the %s.tmp-NNN files left by interrupted runs can be deleted\n", output->final_path);
        return 0;
    }
    output->is_created = 1;
    return 1;
}

/* Close a complete output, once flushed down to its storage device: it is only renamed, or reported as written,
 * when it would survive a power loss; 0 if it is not known to be whole there */
static int wa_cli_output_close(wa_cli_output_t *output)
{
    int is_synced = wa_tool_sync_file(output->file) == 0;
    int close_result = fclose(output->file);
    output->file = NULL;
    return is_synced && close_result == 0;
}

/* Move the temporary file of a complete output to its final path, which becomes its write path: with --force,
 * replacing what is there; without it, never replacing a file (CLI specification, section 3.6, step 4) */
static int wa_cli_output_move_to_final_path(wa_cli_output_t *output, int is_forced)
{
    if (is_forced) {
        if (wa_tool_replace_file(output->temporary_path, output->final_path) != 0) {
            fprintf(stderr, "Error: cannot replace %s\n", output->final_path);
            return 0;
        }
    } else {
        switch (wa_tool_rename_without_replacing(output->temporary_path, output->final_path)) {
        case 0:
            break;
        case 1:
            fprintf(stderr, "Error: %s already exists (use --force to overwrite it)\n", output->final_path);
            return 0;
        default:
            fprintf(stderr, "Error: cannot rename %s to %s\n", output->temporary_path, output->final_path);
            return 0;
        }
    }
    free(output->temporary_path);
    output->temporary_path = NULL;
    return 1;
}

/* Keep complete outputs: their temporary files are renamed to the final paths, the payload file first and the
 * cryptainer last, without replacing a file unless `is_forced`. With --force, what is at `payload_path` belongs to
 * the cryptainer being replaced, even when the new one is bundled (`payload_output_or_null` is NULL): it is moved
 * aside first, put back if an output cannot be renamed, and deleted once both are. So a failure leaves the existing
 * files as they were, never a cryptainer next to the payload of another one; without --force, a payload file
 * renamed before its cryptainer could not be is deleted. If they cannot be put back, nothing is deleted, and the
 * paths of the previous and new files are reported. A directory which cannot be synchronized afterwards is
 * reported too, the outputs being kept. */
static int wa_cli_commit_outputs(int is_forced, wa_cli_output_t *cryptainer_output,
                                 wa_cli_output_t *payload_output_or_null, const char *payload_path)
{
    char *payload_backup_path = NULL;
    int is_payload_moved;

    if (is_forced) {
        /* What a read-only attribute forbids (Windows) is refused before anything is moved */
        const char *read_only_path = wa_tool_file_is_read_only(cryptainer_output->final_path)
                                         ? cryptainer_output->final_path
                                     : wa_tool_file_is_read_only(payload_path) ? payload_path
                                                                               : NULL;
        if (read_only_path != NULL) {
            fprintf(stderr, "Error: cannot replace %s (read-only file)\n", read_only_path);
            return 0;
        }
        if (wa_tool_file_exists(payload_path)) {
            payload_backup_path = wa_tool_move_file_aside(payload_path);
            if (payload_backup_path == NULL) {
                fprintf(stderr, "Error: cannot replace %s\n", payload_path);
                return 0;
            }
        }
    }
    is_payload_moved =
        payload_output_or_null != NULL && wa_cli_output_move_to_final_path(payload_output_or_null, is_forced);
    if ((payload_output_or_null != NULL && !is_payload_moved) ||
        !wa_cli_output_move_to_final_path(cryptainer_output, is_forced)) {
        /* Back to the existing files: the previous payload file, or none */
        int is_restored = payload_backup_path != NULL
                              ? wa_tool_replace_file(payload_backup_path, payload_path) == 0
                              : !is_payload_moved || wa_tool_remove_file(payload_path) == 0;
        if (is_restored && is_payload_moved) {
            payload_output_or_null->is_created = 0; /* The new payload file is replaced, or deleted */
        } else if (!is_restored) {
            fprintf(stderr, "Error: cannot restore the previous state of %s; nothing was deleted:\n",
                    payload_path);
            if (payload_backup_path != NULL) {
                fprintf(stderr, "  the previous payload file is %s\n", payload_backup_path);
            }
            if (payload_output_or_null != NULL) {
                fprintf(stderr, "  the new payload file is %s\n",
                        wa_cli_output_get_write_path(payload_output_or_null));
                payload_output_or_null->is_created = 0;
            }
            fprintf(stderr, "  the new cryptainer file is %s\n", wa_cli_output_get_write_path(cryptainer_output));
            cryptainer_output->is_created = 0;
        }
        free(payload_backup_path);
        return 0;
    }
    /* The outputs are at their final paths, where they may have replaced existing files */
    cryptainer_output->is_created = 0;
    if (payload_output_or_null != NULL) {
        payload_output_or_null->is_created = 0;
    }
    if (payload_backup_path != NULL && wa_tool_remove_file(payload_backup_path) != 0) {
        fprintf(stderr, "Warning: cannot delete %s, the previous version of %s\n", payload_backup_path,
                payload_path);
    }
    free(payload_backup_path);
    /* The files are synchronized already; their creation, renaming and deletion are with their directory */
    if (wa_tool_sync_directory_of_file(cryptainer_output->final_path) != 0) {
        fprintf(stderr, "Error: cannot synchronize the directory of %s\n", cryptainer_output->final_path);
        return 0;
    }
    return 1;
}

/* Close, delete if created by this run and not committed, and release */
static void wa_cli_output_discard(wa_cli_output_t *output)
{
    if (output->file != NULL) {
        (void)fclose(output->file);
        output->file = NULL;
    }
    if (output->is_created) {
        (void)wa_tool_remove_file(wa_cli_output_get_write_path(output));
        output->is_created = 0;
    }
    free(output->temporary_path);
    output->temporary_path = NULL;
}

/* The input file, or stdin for "-" (in binary mode); NULL on failure, reported */
static FILE *wa_cli_open_input_file(const char *input_path)
{
    FILE *input_file;
    if (strcmp(input_path, "-") == 0) {
#if defined(_WIN32)
        (void)_setmode(_fileno(stdin), _O_BINARY);
#endif
        return stdin;
    }
    input_file = wa_tool_open_input_file(input_path);
    if (input_file == NULL) {
        fprintf(stderr, "Error: cannot open the input file %s\n", input_path);
    }
    return input_file;
}

static void wa_cli_close_input_file(FILE *input_file_or_null)
{
    if (input_file_or_null != NULL && input_file_or_null != stdin) {
        (void)fclose(input_file_or_null);
    }
}

/* Encrypt the input in chunks of --chunk-size bytes (no chunk for an empty input), then finalize the cryptainer; 0
 * on failure, reported */
static int wa_cli_encrypt_payload(const wa_cli_arguments_t *arguments, FILE *input_file,
                                  wa_cryptainer_encryptor_t *encryptor)
{
    uint8_t *chunk = (uint8_t *)malloc(arguments->chunk_size);
    wa_status_t status;
    int is_encrypted = 0;
    if (chunk == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        return 0;
    }
    for (;;) {
        size_t read_count = fread(chunk, 1, arguments->chunk_size, input_file);
        if (read_count > 0) {
            status = wa_cryptainer_encryptor_encrypt_chunk(encryptor, chunk, read_count);
            if (status != WA_STATUS_OK) {
                wa_cli_print_status_error("payload encryption failed", status, NULL);
                goto cleanup;
            }
        }
        if (read_count < arguments->chunk_size) {
            if (ferror(input_file)) {
                fprintf(stderr, "Error: cannot read the input file %s\n", arguments->input_path);
                goto cleanup;
            }
            if (feof(input_file)) {
                break;
            }
        }
    }
    status = wa_cryptainer_encryptor_finalize_cryptainer(encryptor);
    if (status != WA_STATUS_OK) {
        wa_cli_print_status_error("finalization failed", status, NULL);
        goto cleanup;
    }
    is_encrypted = 1;

cleanup:
    free(chunk);
    return is_encrypted;
}

/* Run the encryption proper: the payload file first and the cryptainer last (also renamed in that order with
 * --force), so that a new cryptainer never refers to a missing payload. `payload_path` is where the payload file
 * of this cryptainer file goes, or would go if it were not bundled. */
static int wa_cli_encrypt(const wa_cli_arguments_t *arguments, const wa_platform_hooks_t *platform_hooks,
                          const wa_device_profile_t *device_profile, const wa_value_t *metadata_or_null,
                          wa_cli_output_t *cryptainer_output, wa_cli_output_t *payload_output_or_null,
                          const char *payload_path)
{
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_output_sink_t payload_sink;
    wa_output_sink_t cryptainer_sink;
    FILE *input_file;
    wa_status_t status;
    int exit_code = 1;

    input_file = wa_cli_open_input_file(arguments->input_path);
    if (input_file == NULL) {
        return 1;
    }

    if (payload_output_or_null != NULL) {
        if (!wa_cli_output_open(payload_output_or_null, arguments->is_forced)) {
            goto cleanup;
        }
        payload_sink = wa_tool_get_file_sink(payload_output_or_null->file);
    }
    options.platform_hooks = platform_hooks;
    options.document_format = arguments->document_format;
    /* The error line of a creation failure names no location (that of a metadata item is not reported) */
    status = payload_output_or_null != NULL
                 ? wa_cryptainer_encryptor_create_offloaded(device_profile, metadata_or_null, &options, &payload_sink,
                                                            &encryptor, NULL, 0)
                 : wa_cryptainer_encryptor_create_inline(device_profile, metadata_or_null, &options, &encryptor, NULL,
                                                         0);
    if (status != WA_STATUS_OK) {
        wa_cli_print_status_error("cryptainer creation failed", status, NULL);
        goto cleanup;
    }
    if (!wa_cli_encrypt_payload(arguments, input_file, encryptor)) {
        goto cleanup;
    }
    if (payload_output_or_null != NULL && !wa_cli_output_close(payload_output_or_null)) {
        fprintf(stderr, "Error: cannot write %s\n", wa_cli_output_get_write_path(payload_output_or_null));
        goto cleanup;
    }

    if (!wa_cli_output_open(cryptainer_output, arguments->is_forced)) {
        goto cleanup;
    }
    cryptainer_sink = wa_tool_get_file_sink(cryptainer_output->file);
    status = wa_cryptainer_encryptor_write_cryptainer(encryptor, &cryptainer_sink);
    if (!wa_cli_output_close(cryptainer_output) && status == WA_STATUS_OK) {
        status = WA_STATUS_SINK_WRITE_FAILURE;
    }
    if (status != WA_STATUS_OK) {
        wa_cli_print_status_error("cryptainer writing failed", status, NULL);
        goto cleanup;
    }
    if (!wa_cli_commit_outputs(arguments->is_forced, cryptainer_output, payload_output_or_null, payload_path)) {
        goto cleanup;
    }
    printf("%s\n", cryptainer_output->final_path);
    if (payload_output_or_null != NULL) {
        printf("%s\n", payload_output_or_null->final_path);
    }
    exit_code = 0;

cleanup:
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_cli_close_input_file(input_file);
    return exit_code;
}

/* The destination of a flightbox file: its temporary file, created exclusively by the first write (with --force, a
 * leftover temporary file is deleted first, unless it is read-only on Windows), so that a creation refused by its
 * checks creates no file */
typedef struct wa_cli_flightbox_destination {
    const char *temporary_path;
    const char *final_path;
    int is_forced;
    FILE *file;
    int is_created; /* the temporary file was created by this run, and is deleted unless renamed */
    int is_refused; /* a read-only leftover temporary file was refused, which the error printed already says */
} wa_cli_flightbox_destination_t;

static wa_status_t wa_cli_write_to_flightbox_file(void *sink_context, const uint8_t *bytes, size_t length)
{
    wa_cli_flightbox_destination_t *destination = (wa_cli_flightbox_destination_t *)sink_context;
    if (destination->file == NULL) {
        if (destination->is_created || destination->is_refused) {
            return WA_STATUS_SINK_WRITE_FAILURE; /* Closed already, or refused */
        }
        /* Section 3.6, step 3, for the leftover temporary file that --force deletes: an unfinished recording which
         * a read-only attribute protects (Windows) is kept */
        if (destination->is_forced && wa_tool_file_is_read_only(destination->temporary_path)) {
            fprintf(stderr, "Error: cannot replace %s (read-only file)\n", destination->temporary_path);
            destination->is_refused = 1;
            return WA_STATUS_SINK_WRITE_FAILURE;
        }
        destination->file = wa_tool_create_flightbox_temporary_file(destination->temporary_path,
                                                                    destination->final_path, destination->is_forced);
        if (destination->file == NULL) {
            return WA_STATUS_SINK_WRITE_FAILURE;
        }
        destination->is_created = 1;
    }
    if (length == 0) {
        return WA_STATUS_OK;
    }
    return fwrite(bytes, 1, length, destination->file) == length ? WA_STATUS_OK : WA_STATUS_SINK_WRITE_FAILURE;
}

/* A commit flushes the file to its storage device */
static wa_status_t wa_cli_commit_flightbox_file(void *sink_context)
{
    wa_cli_flightbox_destination_t *destination = (wa_cli_flightbox_destination_t *)sink_context;
    return destination->file != NULL && wa_tool_sync_file(destination->file) == 0 ? WA_STATUS_OK
                                                                                    : WA_STATUS_SINK_WRITE_FAILURE;
}

/* Close the temporary file if open, and delete it if this run created it and did not rename it */
static void wa_cli_flightbox_destination_discard(wa_cli_flightbox_destination_t *destination)
{
    if (destination->file != NULL) {
        (void)fclose(destination->file);
        destination->file = NULL;
    }
    if (destination->is_created) {
        (void)wa_tool_remove_file(destination->temporary_path);
        destination->is_created = 0;
    }
}

/* Rename the complete temporary file to the flightbox file (CLI specification, section 3.6): without --force,
 * never replacing a file; with --force, replacing it unless it is read-only (Windows) */
static int wa_cli_rename_flightbox_file(wa_cli_flightbox_destination_t *destination)
{
    const char *final_path = destination->final_path;
    if (destination->is_forced) {
        if (wa_tool_file_is_read_only(final_path)) {
            fprintf(stderr, "Error: cannot replace %s (read-only file)\n", final_path);
            return 0;
        }
        if (wa_tool_replace_file(destination->temporary_path, final_path) != 0) {
            fprintf(stderr, "Error: cannot replace %s\n", final_path);
            return 0;
        }
    } else {
        switch (wa_tool_rename_without_replacing(destination->temporary_path, final_path)) {
        case 0:
            break;
        case 1:
            fprintf(stderr, "Error: %s already exists (use --force to overwrite it)\n", final_path);
            return 0;
        default:
            fprintf(stderr, "Error: cannot rename %s to %s\n", destination->temporary_path, final_path);
            return 0;
        }
    }
    destination->is_created = 0; /* Renamed: kept */
    return 1;
}

/* Encrypt into a flightbox file, written by the library as it encrypts (CLI specification, section 3.4, steps 7 to
 * 13); on failure, the caller discards `destination` */
static int wa_cli_encrypt_flightbox_file(const wa_cli_arguments_t *arguments, const wa_platform_hooks_t *platform_hooks,
                                         const wa_device_profile_t *device_profile, const wa_value_t *metadata_or_null,
                                         wa_cli_flightbox_destination_t *destination)
{
    wa_cryptainer_encryptor_options_t options;
    wa_cryptainer_encryptor_t *encryptor = NULL;
    wa_flightbox_file_sink_t flightbox_file_sink;
    FILE *input_file;
    wa_status_t status;
    int is_closed;
    int exit_code = 1;

    input_file = wa_cli_open_input_file(arguments->input_path);
    if (input_file == NULL) {
        return 1;
    }
    options.platform_hooks = platform_hooks;
    options.document_format = WA_DOCUMENT_FORMAT_CBOR;
    flightbox_file_sink.write = wa_cli_write_to_flightbox_file;
    flightbox_file_sink.commit = wa_cli_commit_flightbox_file;
    flightbox_file_sink.sink_context = destination;
    /* Writes the label and the head, then commits them */
    status = wa_cryptainer_encryptor_create_flightbox_file(device_profile, metadata_or_null, &options,
                                                           &flightbox_file_sink, &encryptor, NULL, 0);
    if (status != WA_STATUS_OK) {
        if (!destination->is_refused) {
            wa_cli_print_status_error("cryptainer creation failed", status, NULL);
        }
        goto cleanup;
    }
    /* The finalization writes the tail, then commits the file */
    if (!wa_cli_encrypt_payload(arguments, input_file, encryptor)) {
        goto cleanup;
    }
    is_closed = destination->file != NULL && fclose(destination->file) == 0;
    destination->file = NULL;
    if (!is_closed) {
        fprintf(stderr, "Error: cannot write %s\n", destination->temporary_path);
        goto cleanup;
    }
    if (!wa_cli_rename_flightbox_file(destination)) {
        goto cleanup;
    }
    /* The file is synchronized already; its creation and renaming are with its directory */
    if (wa_tool_sync_directory_of_file(destination->final_path) != 0) {
        fprintf(stderr, "Error: cannot synchronize the directory of %s\n", destination->final_path);
        goto cleanup;
    }
    printf("%s\n", destination->final_path);
    exit_code = 0;

cleanup:
    wa_cryptainer_encryptor_destroy(encryptor);
    wa_cli_close_input_file(input_file);
    return exit_code;
}

/* Refuse an output path that is one of the input files: with --force, that input would be replaced (and the input
 * file read while being replaced). Only an existing output can be such a file. */
static int wa_cli_check_output_is_not_an_input(const wa_cli_arguments_t *arguments, const char *output_path)
{
    static const char *const input_names[3] = {"input file", "profile", "metadata file"};
    const char *input_paths[3];
    size_t index;
    input_paths[0] = arguments->input_path;
    input_paths[1] = arguments->profile_path;
    input_paths[2] = arguments->metadata_path;
    for (index = 0; index < 3u; ++index) {
        if (input_paths[index] != NULL && strcmp(input_paths[index], "-") != 0 &&
            wa_tool_files_are_same(output_path, input_paths[index])) {
            fprintf(stderr, "Error: the output file %s is the %s\n", output_path, input_names[index]);
            return 0;
        }
    }
    return 1;
}

int main(int argument_count, char **arguments)
{
    wa_cli_arguments_t parsed;
    wa_platform_hooks_t platform_hooks;
    wa_device_profile_t *device_profile = NULL;
    wa_value_t *metadata = NULL;
    char error_location[WA_CLI_ERROR_LOCATION_SIZE];
    char *normalized_basename;
    char *cryptainer_path = NULL; /* or the flightbox file */
    char *payload_path = NULL;    /* or the temporary file of the flightbox file */
    wa_cli_output_t cryptainer_output;
    wa_cli_output_t payload_output;
    wa_cli_flightbox_destination_t flightbox_destination;
    uint8_t *file_content;
    size_t file_length = 0;
    wa_status_t status;
    int exit_code = 1;

    memset(&cryptainer_output, 0, sizeof(cryptainer_output));
    memset(&payload_output, 0, sizeof(payload_output));
    memset(&flightbox_destination, 0, sizeof(flightbox_destination));
    /* On Windows, main()'s arguments are in the ANSI code page, which cannot name every file */
    if (!wa_tool_get_utf8_arguments(&argument_count, &arguments)) {
        fprintf(stderr, "Error: cannot read the command line\n");
        return 1;
    }
    switch (wa_cli_parse_arguments(argument_count, arguments, &parsed)) {
    case 0:
        break;
    case 2:
        wa_cli_print_usage(stdout);
        return 0;
    default:
        wa_cli_print_usage(stderr);
        return 2;
    }
    wa_host_platform_hooks_initialize(&platform_hooks, NULL);
    if (!wa_document_format_is_enabled(parsed.document_format)) {
        fprintf(stderr, "Error: this build does not support the %s format\n",
                parsed.is_flightbox_file                            ? "flightbox"
                : parsed.document_format == WA_DOCUMENT_FORMAT_CBOR ? "cbor"
                                                                    : "json");
        return 1;
    }

    /* Output names, refused early (nothing is generated then) when existing, or when one of the input files. With
     * --bundle, the payload file is the one a previous offloaded cryptainer of that name would have: left there, it
     * would pass for the payload of the new cryptainer, hence refused as well, and deleted with --force. A flightbox
     * file has no payload file: its second output is its temporary file, whose leftover is an unfinished recording,
     * refused as well, and deleted with --force. */
    /* The name of the outputs in Unicode NFC, before the suffix handling; directories and inputs are used as given */
    normalized_basename = wa_tool_get_path_with_nfc_name(
        parsed.output_basename != NULL ? parsed.output_basename : parsed.input_path);
    if (normalized_basename == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto cleanup;
    }
    if (parsed.is_flightbox_file) {
        cryptainer_path = wa_tool_build_flightbox_path(normalized_basename);
    } else {
        cryptainer_path = wa_tool_build_cryptainer_path(normalized_basename, parsed.document_format);
    }
    free(normalized_basename);
    if (cryptainer_path == NULL) {
        fprintf(stderr, "Error: invalid output basename\n");
        goto cleanup;
    }
    payload_path = parsed.is_flightbox_file ? wa_tool_append_suffix(cryptainer_path, WA_TEMPORARY_FILE_SUFFIX)
                                            : wa_tool_build_payload_path(cryptainer_path);
    if (payload_path == NULL) {
        fprintf(stderr, "Error: out of memory\n");
        goto cleanup;
    }
    if (!wa_cli_check_output_is_not_an_input(&parsed, cryptainer_path) ||
        !wa_cli_check_output_is_not_an_input(&parsed, payload_path)) {
        goto cleanup;
    }
    if (!parsed.is_forced) {
        /* A flightbox output exists as a directory entry: a symbolic link there, even a dangling one, is refused now
         * rather than at the exclusive creation or at the rename without replacement. A cryptainer output exists as
         * the target of a link. */
        int (*output_exists)(const char *) = parsed.is_flightbox_file ? wa_tool_path_is_taken : wa_tool_file_exists;
        const char *existing_path = output_exists(cryptainer_path) ? cryptainer_path
                                    : output_exists(payload_path)  ? payload_path
                                                                   : NULL;
        if (existing_path != NULL) {
            fprintf(stderr, "Error: %s already exists (use --force to overwrite it)\n", existing_path);
            goto cleanup;
        }
    }

    /* Profile and metadata */
    file_content = wa_tool_read_file(parsed.profile_path, &file_length);
    if (file_content == NULL) {
        fprintf(stderr, "Error: cannot read the profile %s\n", parsed.profile_path);
        goto cleanup;
    }
    status = wa_device_profile_load_from_cbor(file_content, file_length, &platform_hooks, &device_profile,
                                              error_location, sizeof(error_location));
    free(file_content);
    if (status != WA_STATUS_OK) {
        wa_cli_print_status_error("invalid device profile", status, error_location);
        goto cleanup;
    }
    if (parsed.metadata_path != NULL) {
        file_content = wa_tool_read_file(parsed.metadata_path, &file_length);
        if (file_content == NULL) {
            fprintf(stderr, "Error: cannot read the metadata %s\n", parsed.metadata_path);
            goto cleanup;
        }
        status = wa_value_tree_decode_from_cbor(file_content, file_length, &platform_hooks, &metadata);
        free(file_content);
        if (status != WA_STATUS_OK) {
            wa_cli_print_status_error("invalid metadata", status, NULL);
            goto cleanup;
        }
    }

    if (parsed.is_flightbox_file) {
        flightbox_destination.temporary_path = payload_path;
        flightbox_destination.final_path = cryptainer_path;
        flightbox_destination.is_forced = parsed.is_forced;
        exit_code = wa_cli_encrypt_flightbox_file(&parsed, &platform_hooks, device_profile, metadata,
                                                  &flightbox_destination);
    } else {
        cryptainer_output.final_path = cryptainer_path;
        payload_output.final_path = payload_path;
        exit_code = wa_cli_encrypt(&parsed, &platform_hooks, device_profile, metadata, &cryptainer_output,
                                   parsed.is_bundle ? NULL : &payload_output, payload_path);
    }

cleanup:
    /* On failure, delete what this run created and did not move to a final path, cryptainer first */
    wa_cli_flightbox_destination_discard(&flightbox_destination);
    wa_cli_output_discard(&cryptainer_output);
    wa_cli_output_discard(&payload_output);
    wa_value_destroy(metadata);
    wa_device_profile_destroy(device_profile);
    free(cryptainer_path);
    free(payload_path);
    return exit_code;
}
