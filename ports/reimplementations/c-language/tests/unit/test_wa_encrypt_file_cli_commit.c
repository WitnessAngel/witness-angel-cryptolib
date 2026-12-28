/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Rollback of the commit of the CLI outputs with --force (CLI specification section 3.6, step 5): when the
 * cryptainer file cannot be replaced, the previous payload file is put back; when that, or deleting the new payload
 * file, fails too, nothing is deleted. Directories at the first .tmp-NNN and .old-NNN names are skipped, on Windows
 * as on POSIX systems (section 3.6, step 1). The CLI source is compiled in, its main() renamed, its file replacements
 * and deletions going through wrappers which fail on demand, and its arguments being those given to it (on Windows,
 * the CLI would read them again from the command line of the process). */

int wa_cli_main(int argument_count, char **arguments);
int wa_test_replace_file(const char *source_path, const char *destination_path);
int wa_test_remove_file(const char *path);
int wa_test_get_utf8_arguments(int *argument_count, char ***arguments);

#define main wa_cli_main
#define wa_tool_replace_file wa_test_replace_file
#define wa_tool_remove_file wa_test_remove_file
#define wa_tool_get_utf8_arguments wa_test_get_utf8_arguments
#include "wa_flightbox_encrypt_file_cli.c"
#undef main
#undef wa_tool_replace_file
#undef wa_tool_remove_file
#undef wa_tool_get_utf8_arguments

#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif

#include "wa_minimal_test_harness.h"
#include "wa_test_device_profile_samples.h"

/* The real operations, whose declarations the header gave under the names of the wrappers */
int wa_tool_replace_file(const char *source_path, const char *destination_path);
int wa_tool_remove_file(const char *path);

#define WA_TEST_PATH_SIZE 128u
#define WA_TEST_MAXIMUM_FAILING_OPERATIONS 2u

#define WA_TEST_CRYPTAINER_PATH "wa_test_commit.crypt.json"
#define WA_TEST_PAYLOAD_PATH WA_TEST_CRYPTAINER_PATH ".payload"
#define WA_TEST_CRYPTAINER_TEMPORARY_PATH WA_TEST_CRYPTAINER_PATH ".tmp-000"
#define WA_TEST_PAYLOAD_TEMPORARY_PATH WA_TEST_PAYLOAD_PATH ".tmp-000"
#define WA_TEST_PAYLOAD_BACKUP_PATH WA_TEST_PAYLOAD_PATH ".old-000"

/* The operations which fail: "replace SOURCE DESTINATION" or "remove FILE" */
static const char *wa_test_failing_operations[WA_TEST_MAXIMUM_FAILING_OPERATIONS];

static int wa_test_is_failing(const char *operation)
{
    size_t index;
    for (index = 0; index < WA_TEST_MAXIMUM_FAILING_OPERATIONS; index++) {
        if (wa_test_failing_operations[index] != NULL && strcmp(wa_test_failing_operations[index], operation) == 0) {
            return 1;
        }
    }
    return 0;
}

int wa_test_replace_file(const char *source_path, const char *destination_path)
{
    char operation[2u * WA_TEST_PATH_SIZE];
    (void)snprintf(operation, sizeof(operation), "replace %s %s", source_path, destination_path);
    return wa_test_is_failing(operation) ? -1 : wa_tool_replace_file(source_path, destination_path);
}

int wa_test_remove_file(const char *path)
{
    char operation[2u * WA_TEST_PATH_SIZE];
    (void)snprintf(operation, sizeof(operation), "remove %s", path);
    return wa_test_is_failing(operation) ? -1 : wa_tool_remove_file(path);
}

/* The arguments given to wa_cli_main() are kept, ASCII paths being the same in the ANSI code page and in UTF-8 */
int wa_test_get_utf8_arguments(int *argument_count, char ***arguments)
{
    (void)argument_count;
    (void)arguments;
    return 1;
}

static void wa_test_delete_files(void)
{
    (void)remove(WA_TEST_CRYPTAINER_PATH);
    (void)remove(WA_TEST_PAYLOAD_PATH);
    (void)remove(WA_TEST_CRYPTAINER_TEMPORARY_PATH);
    (void)remove(WA_TEST_PAYLOAD_TEMPORARY_PATH);
    (void)remove(WA_TEST_PAYLOAD_BACKUP_PATH);
}

static int wa_test_write_file(const char *path, const char *content)
{
    FILE *file = fopen(path, "wb");
    int is_written;
    if (file == NULL) {
        return 0;
    }
    is_written = fputs(content, file) >= 0;
    return fclose(file) == 0 && is_written;
}

/* 1 if the file exists with exactly this content, 0 if it does not exist, -1 otherwise */
static int wa_test_file_content_is(const char *path, const char *content)
{
    char buffer[WA_TEST_PATH_SIZE];
    size_t length;
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    length = fread(buffer, 1, sizeof(buffer), file);
    (void)fclose(file);
    return length == strlen(content) && memcmp(buffer, content, length) == 0 ? 1 : -1;
}

/* A complete output of a forced run, in its temporary file */
static int wa_test_write_forced_output(wa_cli_output_t *output, const char *final_path, const char *content)
{
    memset(output, 0, sizeof(*output));
    output->final_path = final_path;
    if (!wa_cli_output_open(output, 1)) {
        return 0;
    }
    if (fputs(content, output->file) < 0) {
        (void)wa_cli_output_close(output);
        return 0;
    }
    return wa_cli_output_close(output);
}

/* Commit both outputs of a forced run, a previous cryptainer file being there, with up to two failing operations,
 * then discard them as main() does after a failure: whether the commit succeeded, -1 if it could not be tried */
static int wa_test_commit_with_failures(int has_previous_payload, const char *first_failing_operation,
                                        const char *second_failing_operation)
{
    wa_cli_output_t cryptainer_output;
    wa_cli_output_t payload_output;
    int is_committed;
    wa_test_delete_files();
    if (!wa_test_write_file(WA_TEST_CRYPTAINER_PATH, "previous cryptainer") ||
        (has_previous_payload && !wa_test_write_file(WA_TEST_PAYLOAD_PATH, "previous payload")) ||
        !wa_test_write_forced_output(&payload_output, WA_TEST_PAYLOAD_PATH, "new payload") ||
        !wa_test_write_forced_output(&cryptainer_output, WA_TEST_CRYPTAINER_PATH, "new cryptainer")) {
        return -1;
    }
    wa_test_failing_operations[0] = first_failing_operation;
    wa_test_failing_operations[1] = second_failing_operation;
    is_committed = wa_cli_commit_outputs(1, &cryptainer_output, &payload_output, WA_TEST_PAYLOAD_PATH);
    wa_test_failing_operations[0] = NULL;
    wa_test_failing_operations[1] = NULL;
    wa_cli_output_discard(&cryptainer_output);
    wa_cli_output_discard(&payload_output);
    return is_committed;
}

static void test_failed_commit_puts_the_previous_payload_file_back(void)
{
    WA_REQUIRE(wa_test_commit_with_failures(
                   1, "replace " WA_TEST_CRYPTAINER_TEMPORARY_PATH " " WA_TEST_CRYPTAINER_PATH, NULL) == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_PATH, "previous cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_PATH, "previous payload") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_TEMPORARY_PATH, "") == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_TEMPORARY_PATH, "") == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_BACKUP_PATH, "") == 0);
    wa_test_delete_files();
}

static void test_rollback_unable_to_put_the_previous_payload_file_back_deletes_nothing(void)
{
    WA_REQUIRE(wa_test_commit_with_failures(1, "replace " WA_TEST_CRYPTAINER_TEMPORARY_PATH " " WA_TEST_CRYPTAINER_PATH,
                                            "replace " WA_TEST_PAYLOAD_BACKUP_PATH " " WA_TEST_PAYLOAD_PATH) == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_PATH, "previous cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_BACKUP_PATH, "previous payload") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_PATH, "new payload") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_TEMPORARY_PATH, "new cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_TEMPORARY_PATH, "") == 0);
    wa_test_delete_files();
}

static void test_rollback_unable_to_delete_the_new_payload_file_deletes_nothing(void)
{
    WA_REQUIRE(wa_test_commit_with_failures(0, "replace " WA_TEST_CRYPTAINER_TEMPORARY_PATH " " WA_TEST_CRYPTAINER_PATH,
                                            "remove " WA_TEST_PAYLOAD_PATH) == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_PATH, "previous cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_PATH, "new payload") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_TEMPORARY_PATH, "new cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_BACKUP_PATH, "") == 0);
    wa_test_delete_files();
}

static void test_commit_without_failure_replaces_both_files(void)
{
    WA_REQUIRE(wa_test_commit_with_failures(1, NULL, NULL) == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_PATH, "new cryptainer") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_PATH, "new payload") == 1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_CRYPTAINER_TEMPORARY_PATH, "") == 0);
    WA_CHECK(wa_test_file_content_is(WA_TEST_PAYLOAD_BACKUP_PATH, "") == 0);
    wa_test_delete_files();
}

#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
#define WA_TEST_RUN_BASENAME "wa_test_commit_run"
#define WA_TEST_RUN_INPUT_PATH WA_TEST_RUN_BASENAME ".bin"
#define WA_TEST_RUN_PROFILE_PATH WA_TEST_RUN_BASENAME "_profile.cbor"
#define WA_TEST_RUN_CRYPTAINER_PATH WA_TEST_RUN_BASENAME ".crypt.cbor"
#define WA_TEST_RUN_PAYLOAD_PATH WA_TEST_RUN_CRYPTAINER_PATH ".payload"
#define WA_TEST_RUN_SIBLING_COUNT 3u

/* The first names, taken by directories, and the next ones, which the run uses and must not leave */
static const char *const wa_test_run_directory_paths[WA_TEST_RUN_SIBLING_COUNT] = {
    WA_TEST_RUN_CRYPTAINER_PATH ".tmp-000", WA_TEST_RUN_PAYLOAD_PATH ".tmp-000", WA_TEST_RUN_PAYLOAD_PATH ".old-000"};
static const char *const wa_test_run_next_sibling_paths[WA_TEST_RUN_SIBLING_COUNT] = {
    WA_TEST_RUN_CRYPTAINER_PATH ".tmp-001", WA_TEST_RUN_PAYLOAD_PATH ".tmp-001", WA_TEST_RUN_PAYLOAD_PATH ".old-001"};

static int wa_test_make_directory(const char *path)
{
#if defined(_WIN32)
    return _mkdir(path) == 0;
#else
    return mkdir(path, 0700) == 0;
#endif
}

/* Whether the directory was removed, which it is only when empty */
static int wa_test_remove_empty_directory(const char *path)
{
#if defined(_WIN32)
    return _rmdir(path) == 0;
#else
    return rmdir(path) == 0;
#endif
}

static int wa_test_is_directory(const char *path)
{
#if defined(_WIN32)
    struct _stat entry_status;
    return _stat(path, &entry_status) == 0 && (entry_status.st_mode & _S_IFMT) == _S_IFDIR;
#else
    struct stat entry_status;
    return lstat(path, &entry_status) == 0 && S_ISDIR(entry_status.st_mode);
#endif
}

static void wa_test_delete_run_files(void)
{
    size_t index;
    (void)remove(WA_TEST_RUN_INPUT_PATH);
    (void)remove(WA_TEST_RUN_PROFILE_PATH);
    (void)remove(WA_TEST_RUN_CRYPTAINER_PATH);
    (void)remove(WA_TEST_RUN_PAYLOAD_PATH);
    for (index = 0; index < WA_TEST_RUN_SIBLING_COUNT; index++) {
        (void)wa_test_remove_empty_directory(wa_test_run_directory_paths[index]);
        (void)remove(wa_test_run_next_sibling_paths[index]);
    }
}

static int wa_test_write_profile_file(const char *path)
{
    size_t length = 0;
    uint8_t *cbor = wa_test_get_device_profile_sample_cbor("minimal_rsa_authenticator", &length);
    FILE *file = cbor != NULL ? fopen(path, "wb") : NULL;
    int is_written = file != NULL && fwrite(cbor, 1, length, file) == length;
    if (file != NULL && fclose(file) != 0) {
        is_written = 0;
    }
    free(cbor);
    return is_written;
}

/* Empty directories at the .tmp-000 names of both outputs and at the .old-000 name of the payload file are names in
 * use: a forced run takes the next numbers and leaves the directories as they are. On Windows, the exclusive creation
 * over a directory fails with access denied, not with "file exists" (review finding C-PAR-1). */
static void test_forced_run_skips_directories_at_sibling_names(void)
{
    char *arguments[] = {(char *)"wa_flightbox_encrypt_file_cli",
                         (char *)"-p",
                         (char *)WA_TEST_RUN_PROFILE_PATH,
                         (char *)"--format",
                         (char *)"cbor",
                         (char *)"--force",
                         (char *)"-o",
                         (char *)WA_TEST_RUN_BASENAME,
                         (char *)WA_TEST_RUN_INPUT_PATH,
                         NULL};
    int argument_count = (int)(sizeof(arguments) / sizeof(arguments[0])) - 1;
    size_t index;
    wa_test_delete_run_files();
    WA_REQUIRE(wa_test_write_profile_file(WA_TEST_RUN_PROFILE_PATH));
    WA_REQUIRE(wa_test_write_file(WA_TEST_RUN_INPUT_PATH, "recording to encrypt"));
    WA_REQUIRE(wa_test_write_file(WA_TEST_RUN_CRYPTAINER_PATH, "previous cryptainer"));
    WA_REQUIRE(wa_test_write_file(WA_TEST_RUN_PAYLOAD_PATH, "previous payload"));
    for (index = 0; index < WA_TEST_RUN_SIBLING_COUNT; index++) {
        WA_REQUIRE(wa_test_make_directory(wa_test_run_directory_paths[index]));
    }

    WA_CHECK(wa_cli_main(argument_count, arguments) == 0);
    /* Both outputs replaced: their content is no longer the previous one, and they are not missing */
    WA_CHECK(wa_test_file_content_is(WA_TEST_RUN_CRYPTAINER_PATH, "previous cryptainer") == -1);
    WA_CHECK(wa_test_file_content_is(WA_TEST_RUN_PAYLOAD_PATH, "previous payload") == -1);
    for (index = 0; index < WA_TEST_RUN_SIBLING_COUNT; index++) {
        WA_CHECK(!wa_tool_path_is_taken(wa_test_run_next_sibling_paths[index]));
        WA_CHECK(wa_test_is_directory(wa_test_run_directory_paths[index]));
        WA_CHECK(wa_test_remove_empty_directory(wa_test_run_directory_paths[index])); /* Still empty */
    }
    wa_test_delete_run_files();
}
#endif /* WA_DOCUMENT_FORMAT_CBOR_ENABLED */

int main(void)
{
    WA_RUN_TEST(test_commit_without_failure_replaces_both_files);
    WA_RUN_TEST(test_failed_commit_puts_the_previous_payload_file_back);
    WA_RUN_TEST(test_rollback_unable_to_put_the_previous_payload_file_back_deletes_nothing);
    WA_RUN_TEST(test_rollback_unable_to_delete_the_new_payload_file_deletes_nothing);
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    WA_RUN_TEST(test_forced_run_skips_directories_at_sibling_names);
#endif
    return wa_test_finish();
}
