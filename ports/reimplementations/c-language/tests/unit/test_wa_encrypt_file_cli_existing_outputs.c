/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Existing outputs of the CLI without --force (CLI specification section 3.5): a flightbox output exists as a
 * directory entry, so that a symbolic link there, even a dangling one, is refused before anything is read; a
 * cryptainer output exists as the target of a link. The CLI source is compiled in, its main() renamed; each run is
 * given a profile that does not exist, so that a run which gets past the check of its outputs fails on reading it. */

int wa_cli_main(int argument_count, char **arguments);

#define main wa_cli_main
#include "wa_flightbox_encrypt_file_cli.c"
#undef main

#include "wa_minimal_test_harness.h"

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define WA_TEST_REGULAR_PATH "wa_test_existing_outputs_regular.bin"
#define WA_TEST_MISSING_PATH "wa_test_existing_outputs_missing.bin"
#define WA_TEST_DANGLING_LINK_PATH "wa_test_existing_outputs_dangling"
#define WA_TEST_LINK_TARGET_PATH "wa_test_existing_outputs_no_such_target"
#define WA_TEST_OUTPUT_BASENAME "wa_test_existing_outputs_out"
#define WA_TEST_FLIGHTBOX_PATH WA_TEST_OUTPUT_BASENAME WA_FLIGHTBOX_FILE_SUFFIX
#define WA_TEST_TEMPORARY_PATH WA_TEST_FLIGHTBOX_PATH WA_TEMPORARY_FILE_SUFFIX
#define WA_TEST_STDERR_PATH "wa_test_existing_outputs_stderr.txt"
#define WA_TEST_STDERR_SIZE 1024u

static void test_path_is_taken_follows_no_link(void)
{
    FILE *file;
    (void)remove(WA_TEST_REGULAR_PATH);
    (void)remove(WA_TEST_MISSING_PATH);
    file = fopen(WA_TEST_REGULAR_PATH, "wb");
    WA_REQUIRE(file != NULL);
    WA_REQUIRE(fclose(file) == 0);
    WA_CHECK(wa_tool_path_is_taken(WA_TEST_REGULAR_PATH) == 1);
    WA_CHECK(wa_tool_file_exists(WA_TEST_REGULAR_PATH) == 1);
    WA_CHECK(wa_tool_path_is_taken(WA_TEST_MISSING_PATH) == 0);
    WA_CHECK(wa_tool_file_exists(WA_TEST_MISSING_PATH) == 0);
    WA_CHECK(wa_tool_path_is_taken(".") == 1); /* A directory is taken too */
    (void)remove(WA_TEST_REGULAR_PATH);
#if !defined(_WIN32)
    (void)unlink(WA_TEST_DANGLING_LINK_PATH);
    WA_REQUIRE(symlink(WA_TEST_LINK_TARGET_PATH, WA_TEST_DANGLING_LINK_PATH) == 0);
    WA_CHECK(wa_tool_path_is_taken(WA_TEST_DANGLING_LINK_PATH) == 1);
    WA_CHECK(wa_tool_file_exists(WA_TEST_DANGLING_LINK_PATH) == 0);
    (void)unlink(WA_TEST_DANGLING_LINK_PATH);
#endif
}

#if !defined(_WIN32)

/* Run the CLI on a missing input with a missing profile, with `format_name` (NULL for the build default) and without
 * --force, its stderr going to `stderr_text`: the exit code, or -1 if the run could not be made */
static int wa_test_run_cli(const char *format_name, char *stderr_text, size_t stderr_size)
{
    char *arguments[9];
    int argument_count = 0;
    int saved_stderr;
    int stderr_file;
    int exit_code;
    ssize_t length;
    arguments[argument_count++] = (char *)"wa_flightbox_encrypt_file_cli";
    arguments[argument_count++] = (char *)"-p";
    arguments[argument_count++] = (char *)"wa_test_existing_outputs_no_profile.cbor";
    arguments[argument_count++] = (char *)"-o";
    arguments[argument_count++] = (char *)WA_TEST_OUTPUT_BASENAME;
    if (format_name != NULL) {
        arguments[argument_count++] = (char *)"--format";
        arguments[argument_count++] = (char *)format_name;
    }
    arguments[argument_count++] = (char *)WA_TEST_MISSING_PATH;
    arguments[argument_count] = NULL;

    (void)fflush(stderr);
    saved_stderr = dup(STDERR_FILENO);
    stderr_file = open(WA_TEST_STDERR_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (saved_stderr < 0 || stderr_file < 0 || dup2(stderr_file, STDERR_FILENO) < 0) {
        return -1;
    }
    exit_code = wa_cli_main(argument_count, arguments);
    (void)fflush(stderr);
    (void)dup2(saved_stderr, STDERR_FILENO);
    (void)close(saved_stderr);
    (void)close(stderr_file);

    stderr_file = open(WA_TEST_STDERR_PATH, O_RDONLY);
    if (stderr_file < 0) {
        return -1;
    }
    length = read(stderr_file, stderr_text, stderr_size - 1u);
    (void)close(stderr_file);
    (void)unlink(WA_TEST_STDERR_PATH);
    stderr_text[length < 0 ? 0 : (size_t)length] = '\0';
    return exit_code;
}

/* 1 if `path` is a symbolic link to WA_TEST_LINK_TARGET_PATH, which does not exist */
static int wa_test_is_dangling_link(const char *path)
{
    struct stat entry_status;
    char target[64];
    ssize_t length = readlink(path, target, sizeof(target) - 1u);
    if (lstat(path, &entry_status) != 0 || !S_ISLNK(entry_status.st_mode) || length < 0) {
        return 0;
    }
    target[length] = '\0';
    return strcmp(target, WA_TEST_LINK_TARGET_PATH) == 0 && !wa_tool_file_exists(WA_TEST_LINK_TARGET_PATH);
}

#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
static void test_dangling_links_at_flightbox_outputs_are_refused(void)
{
    static const char *const output_paths[] = {WA_TEST_FLIGHTBOX_PATH, WA_TEST_TEMPORARY_PATH};
    size_t index;
    for (index = 0; index < sizeof(output_paths) / sizeof(output_paths[0]); ++index) {
        char stderr_text[WA_TEST_STDERR_SIZE];
        char expected_message[256];
        (void)unlink(WA_TEST_FLIGHTBOX_PATH);
        (void)unlink(WA_TEST_TEMPORARY_PATH);
        WA_REQUIRE(symlink(WA_TEST_LINK_TARGET_PATH, output_paths[index]) == 0);
        WA_CHECK(wa_test_run_cli("flightbox", stderr_text, sizeof(stderr_text)) == 1);
        (void)snprintf(expected_message, sizeof(expected_message),
                       "Error: %s already exists (use --force to overwrite it)\n", output_paths[index]);
        WA_CHECK(strcmp(stderr_text, expected_message) == 0); /* Refused before the profile is read */
        WA_CHECK(wa_test_is_dangling_link(output_paths[index]));
        WA_CHECK(!wa_tool_path_is_taken(output_paths[1u - index]));
        (void)unlink(output_paths[index]);
    }
}
#endif

static void test_dangling_link_at_cryptainer_output_is_not_existing(void)
{
    const char *suffix = wa_document_format_get_cryptainer_suffix(WA_DOCUMENT_FORMAT_BUILD_DEFAULT);
    char cryptainer_path[128];
    char stderr_text[WA_TEST_STDERR_SIZE];
    WA_REQUIRE(suffix != NULL);
    (void)snprintf(cryptainer_path, sizeof(cryptainer_path), "%s%s", WA_TEST_OUTPUT_BASENAME, suffix);
    (void)unlink(cryptainer_path);
    WA_REQUIRE(symlink(WA_TEST_LINK_TARGET_PATH, cryptainer_path) == 0);
    WA_CHECK(wa_test_run_cli(NULL, stderr_text, sizeof(stderr_text)) == 1);
    WA_CHECK(strstr(stderr_text, "already exists") == NULL);
    WA_CHECK(strstr(stderr_text, "Error: cannot read the profile wa_test_existing_outputs_no_profile.cbor") != NULL);
    WA_CHECK(wa_test_is_dangling_link(cryptainer_path));
    (void)unlink(cryptainer_path);
}

#endif /* !_WIN32 */

int main(void)
{
    WA_RUN_TEST(test_path_is_taken_follows_no_link);
#if !defined(_WIN32)
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    WA_RUN_TEST(test_dangling_links_at_flightbox_outputs_are_refused);
#endif
    WA_RUN_TEST(test_dangling_link_at_cryptainer_output_is_not_existing);
#endif
    return wa_test_finish();
}
