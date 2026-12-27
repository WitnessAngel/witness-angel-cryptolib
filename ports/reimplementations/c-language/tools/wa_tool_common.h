/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Helpers shared by the host CLI and the test driver: whole-file reading, exclusive file creation, file sinks,
 * cryptainer output naming (design D14) and Unicode normalization of names, hex, status names.
 *
 * Paths are those of main()'s arguments: in the ANSI code page on Windows, unless wa_tool_get_utf8_arguments() is
 * called first. */

#ifndef WA_TOOL_COMMON_H
#define WA_TOOL_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "wa_flightbox/wa_flightbox.h"

/* "WA_STATUS_OK", "WA_STATUS_INVALID_PROFILE"... or "WA_STATUS_<unknown>" */
const char *wa_tool_get_status_name(wa_status_t status);

/* On Windows, replace main()'s arguments by the UTF-8 conversion of the wide-character command line (kept for the
 * life of the process), every path given to the functions below being UTF-8 from then on: files are reachable
 * whatever their name, which the ANSI code page of main()'s arguments does not allow. Unlike main()'s, these
 * arguments have no wildcard expanded. Nothing to do elsewhere. 1, or 0 on failure (arguments unchanged). */
int wa_tool_get_utf8_arguments(int *argument_count, char ***arguments);

/* Open for binary reading; NULL on failure */
FILE *wa_tool_open_input_file(const char *path);

/* Read a whole file ("-" for stdin) into a malloc()'d buffer (at least 1 byte); NULL on failure */
uint8_t *wa_tool_read_file(const char *path, size_t *length_out);

/* 1 if a file (or directory) exists at `path`, readable or not; a symbolic link is followed, a dangling one being no
 * file */
int wa_tool_file_exists(const char *path);

/* 1 if `path` names a directory entry of any kind, readable or not: a symbolic link, even a dangling one, is not
 * followed (lstat() on POSIX systems; on Windows GetFileAttributesW(), which does not follow reparse points) */
int wa_tool_path_is_taken(const char *path);

/* 1 if both paths exist and are the same file (whatever their spelling, links included) */
int wa_tool_files_are_same(const char *path_a, const char *path_b);

/* Open for binary writing: exclusive creation (failing if the file exists), or truncation with `force` */
FILE *wa_tool_open_output_file(const char *path, int force);

/* Exclusive creation of a new file next to `final_path`, named "<final_path>.tmp-NNN" with the first number whose
 * name is free (an existing entry of any kind, a symbolic link to nothing included, being skipped and left as it
 * is); its malloc()'d name goes to `*temporary_path_out`. On POSIX systems it has the permissions 0644 narrowed by
 * the umask, or with `is_forced`, exactly the permission bits of `final_path` when that is an existing regular file,
 * which it is meant to replace (a symbolic link is not followed). NULL on failure. */
FILE *wa_tool_open_temporary_output_file(const char *final_path, int is_forced, char **temporary_path_out);

/* Exclusive creation of the temporary file of a flightbox file, `temporary_path` (the flightbox file `final_path`
 * followed by WA_TEMPORARY_FILE_SUFFIX). With `force`, a leftover file at `temporary_path` is deleted first (a
 * symbolic link itself, not its target), and on POSIX systems the new file gets the permission bits of `final_path`
 * when that is an existing regular file, which it is meant to replace. NULL on failure. */
FILE *wa_tool_create_flightbox_temporary_file(const char *temporary_path, const char *final_path, int force);

/* Rename `source_path` to `destination_path` without replacing an existing file (renameat2() with RENAME_NOREPLACE
 * on Linux, renamex_np() with RENAME_EXCL on Apple systems, MoveFileExW() written through and without
 * MOVEFILE_REPLACE_EXISTING on Windows; else link() then unlink(); else a check then rename()): 0 on success, 1 when
 * `destination_path` exists (nothing renamed), -1 on any other failure. */
int wa_tool_rename_without_replacing(const char *source_path, const char *destination_path);

/* Rename `source_path` to `destination_path`, replacing it if it exists (on the same file system); 0 or -1. To
 * survive a power loss, the source is to be synchronized before, and the directory after. */
int wa_tool_replace_file(const char *source_path, const char *destination_path);

/* Rename the file at `path` to a new name next to it, "<path>.old-NNN", returned malloc()'d; NULL on failure, the
 * file being left in place */
char *wa_tool_move_file_aside(const char *path);

/* 1 if `path` is an existing file that the system refuses to replace or delete because of its read-only attribute
 * (Windows; always 0 on POSIX systems, where this only depends on the directory) */
int wa_tool_file_is_read_only(const char *path);

/* Delete a file; 0 or -1 */
int wa_tool_remove_file(const char *path);

/* Flush an open output file down to its storage device; 0 or -1 */
int wa_tool_sync_file(FILE *file);

/* Make the creations, renamings and deletions done in the directory of `path` durable (POSIX systems; nothing to
 * do on Windows, where renamings are written through); 0 or -1. A directory which cannot be opened for lack of
 * permission (EACCES, EPERM, such as a 0300 drop box), or whose file system cannot synchronize directories (EINVAL),
 * has nothing to synchronize: 0. */
int wa_tool_sync_directory_of_file(const char *path);

/* A sink writing to an open FILE (context: the FILE) */
wa_output_sink_t wa_tool_get_file_sink(FILE *file);

/* Cryptainer path (design D14): a trailing ".crypt", ".crypt.json", ".crypt.cbor" or ".flightbox", in any letter
 * case, is stripped from `basename`, once, then the lowercase suffix of `document_format` is appended. malloc()'d,
 * NULL on failure, also when nothing is left to name the file, and on Windows when the file name (what follows the last
 * '/' or '\') holds ':', which would name an NTFS alternate data stream or a drive-relative path. */
char *wa_tool_build_cryptainer_path(const char *basename, wa_document_format_t document_format);

/* Flightbox file path: `basename` stripped and checked as for a cryptainer path, followed by
 * WA_FLIGHTBOX_FILE_SUFFIX. malloc()'d, NULL on failure, as for a cryptainer path. */
char *wa_tool_build_flightbox_path(const char *basename);

/* `path` + `suffix`, malloc()'d; NULL on failure */
char *wa_tool_append_suffix(const char *path, const char *suffix);

/* `path` + WA_OFFLOADED_PAYLOAD_SUFFIX, malloc()'d */
char *wa_tool_build_payload_path(const char *cryptainer_path);

/* Unicode Normalization Form C of a UTF-8 name (CLI specification section 2.5), malloc()'d: e.g. "e" followed by
 * U+0301 becomes U+00E9, so that a name has the same bytes whatever the system which typed it. NFC, not NFKC:
 * compatibility characters such as U+FB01 are kept. A name which is not valid UTF-8 (or which the normalizer of the
 * system refuses) is copied as given, never partially normalized. NormalizeString() on Windows, CoreFoundation on
 * Apple systems, utf8proc elsewhere; the library itself has no Unicode tables, and uses names as given. NULL only
 * when out of memory. */
char *wa_tool_get_nfc_name(const char *name);

/* `path` with its last component (after the last '/', or '/' or '\\' on Windows) converted as by
 * wa_tool_get_nfc_name(); the directory part designates existing directories, so it is kept as given. malloc()'d,
 * NULL only when out of memory. */
char *wa_tool_get_path_with_nfc_name(const char *path);

/* 1 if `text` is `lowercase_word` in any ASCII letter case, else 0 */
int wa_tool_equals_ignoring_case(const char *text, const char *lowercase_word);

/* "json" -> JSON, "cbor" -> CBOR (any letter case); 0 if unknown */
int wa_tool_parse_document_format(const char *name, wa_document_format_t *format_out);

/* Hex decoding into a malloc()'d buffer (at least 1 byte); "" gives 0 bytes; NULL on invalid hex */
uint8_t *wa_tool_decode_hex(const char *hex, size_t *length_out);

/* Print bytes as lowercase hex */
void wa_tool_print_hex(FILE *stream, const uint8_t *bytes, size_t length);

#endif /* WA_TOOL_COMMON_H */
