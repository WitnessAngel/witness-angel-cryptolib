/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Rollback of the commit of the CLI outputs with --force (CLI specification section 3.6, step 5): when the
 * cryptainer file cannot be replaced, the previous payload file is put back; when that, or deleting the new payload
 * file, fails too, nothing is deleted. The CLI source is compiled in, its main() renamed, and its file replacements
 * and deletions go through wrappers which fail on demand. */

int wa_cli_main(int argument_count, char **arguments);
int wa_test_replace_file(const char *source_path, const char *destination_path);
int wa_test_remove_file(const char *path);

#define main wa_cli_main
#define wa_tool_replace_file wa_test_replace_file
#define wa_tool_remove_file wa_test_remove_file
#include "wa_flightbox_encrypt_file_cli.c"
#undef main
#undef wa_tool_replace_file
#undef wa_tool_remove_file

#include "wa_minimal_test_harness.h"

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

int main(void)
{
    WA_RUN_TEST(test_commit_without_failure_replaces_both_files);
    WA_RUN_TEST(test_failed_commit_puts_the_previous_payload_file_back);
    WA_RUN_TEST(test_rollback_unable_to_put_the_previous_payload_file_back_deletes_nothing);
    WA_RUN_TEST(test_rollback_unable_to_delete_the_new_payload_file_deletes_nothing);
    return wa_test_finish();
}
