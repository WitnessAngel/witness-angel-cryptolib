/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Unicode normalization of the names created by the host tools (CLI specification section 2.5): NFC of valid
 * UTF-8 names, through the normalizer of the system, names which are not valid UTF-8 kept as given, and only the
 * last component of a path converted. */

#include <stdlib.h>
#include <string.h>

#include "wa_flightbox/wa_flightbox.h"
#include "wa_minimal_test_harness.h"
#include "wa_tool_common.h"

/* "Café": U+00E9 in NFC, "e" and U+0301 in NFD */
#define WA_TEST_NFC_CAFE "Caf\xc3\xa9"
#define WA_TEST_NFD_CAFE "Cafe\xcc\x81"

static void wa_test_check_nfc_name(const char *name, const char *expected)
{
    char *normalized_name = wa_tool_get_nfc_name(name);
    WA_REQUIRE(normalized_name != NULL);
    WA_CHECK_TEXT(normalized_name, strlen(normalized_name), expected);
    free(normalized_name);
}

static void wa_test_check_path_with_nfc_name(const char *path, const char *expected)
{
    char *normalized_path = wa_tool_get_path_with_nfc_name(path);
    WA_REQUIRE(normalized_path != NULL);
    WA_CHECK_TEXT(normalized_path, strlen(normalized_path), expected);
    free(normalized_path);
}

static void test_names_in_nfc(void)
{
    wa_test_check_nfc_name(WA_TEST_NFD_CAFE, WA_TEST_NFC_CAFE);
    wa_test_check_nfc_name(WA_TEST_NFC_CAFE, WA_TEST_NFC_CAFE);
    wa_test_check_nfc_name("recording.bin", "recording.bin");
    wa_test_check_nfc_name("", "");
    /* Hangul conjoining jamo (U+1112 U+1161 U+11AB) give U+D55C */
    wa_test_check_nfc_name("\xe1\x84\x92\xe1\x85\xa1\xe1\x86\xab", "\xed\x95\x9c");
    /* "Tiếng Việt" with stacked marks: e + U+0302 + U+0301 gives U+1EBF, e + U+0323 + U+0302 gives U+1EC7 */
    wa_test_check_nfc_name("Tie\xcc\x82\xcc\x81ng Vie\xcc\xa3\xcc\x82t", "Ti\xe1\xba\xbfng Vi\xe1\xbb\x87t");
    /* NFC, not NFKC: the ligature U+FB01 and the superscript U+00B2 are kept */
    wa_test_check_nfc_name("\xef\xac\x81le\xc2\xb2", "\xef\xac\x81le\xc2\xb2");
}

static void test_invalid_utf8_names_kept(void)
{
    wa_test_check_nfc_name("Caf\xe9", "Caf\xe9"); /* Latin-1 */
    /* Never partially normalized around an invalid sequence */
    wa_test_check_nfc_name(WA_TEST_NFD_CAFE "\xe9", WA_TEST_NFD_CAFE "\xe9");
    wa_test_check_nfc_name(WA_TEST_NFD_CAFE "\xed\xb2\x80", WA_TEST_NFD_CAFE "\xed\xb2\x80"); /* Encoded surrogate */
    wa_test_check_nfc_name(WA_TEST_NFD_CAFE "\xc0\xaf", WA_TEST_NFD_CAFE "\xc0\xaf");         /* Overlong "/" */
}

static void test_only_last_path_component_normalized(void)
{
    wa_test_check_path_with_nfc_name(WA_TEST_NFD_CAFE, WA_TEST_NFC_CAFE);
    wa_test_check_path_with_nfc_name("R\xc3\xa9p/" WA_TEST_NFD_CAFE, "R\xc3\xa9p/" WA_TEST_NFC_CAFE);
    wa_test_check_path_with_nfc_name("Re\xcc\x81p/" WA_TEST_NFD_CAFE, "Re\xcc\x81p/" WA_TEST_NFC_CAFE);
    wa_test_check_path_with_nfc_name("/abs/Re\xcc\x81p/x", "/abs/Re\xcc\x81p/x");
    wa_test_check_path_with_nfc_name("Re\xcc\x81p/", "Re\xcc\x81p/");
#if defined(_WIN32)
    wa_test_check_path_with_nfc_name("Re\xcc\x81p\\" WA_TEST_NFD_CAFE, "Re\xcc\x81p\\" WA_TEST_NFC_CAFE);
#else
    /* A backslash is part of a name on POSIX systems */
    wa_test_check_path_with_nfc_name("Re\xcc\x81p\\" WA_TEST_NFD_CAFE, "R\xc3\xa9p\\" WA_TEST_NFC_CAFE);
#endif
}

static void test_cryptainer_names_from_nfd_basenames(void)
{
    /* The CLI normalizes first, then strips a cryptainer suffix in any letter case */
    char *normalized_basename = wa_tool_get_path_with_nfc_name(WA_TEST_NFD_CAFE ".CRYPT");
    char *cryptainer_path;
    WA_REQUIRE(normalized_basename != NULL);
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    cryptainer_path = wa_tool_build_cryptainer_path(normalized_basename, WA_DOCUMENT_FORMAT_CBOR);
#else
    cryptainer_path = wa_tool_build_cryptainer_path(normalized_basename, WA_DOCUMENT_FORMAT_JSON);
#endif
    free(normalized_basename);
    WA_REQUIRE(cryptainer_path != NULL);
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    WA_CHECK_TEXT(cryptainer_path, strlen(cryptainer_path), WA_TEST_NFC_CAFE ".crypt.cbor");
#else
    WA_CHECK_TEXT(cryptainer_path, strlen(cryptainer_path), WA_TEST_NFC_CAFE ".crypt.json");
#endif
    free(cryptainer_path);
}

static void wa_test_check_cryptainer_path(const char *basename, wa_document_format_t document_format,
                                          const char *expected)
{
    char *path = wa_tool_build_cryptainer_path(basename, document_format);
    WA_REQUIRE(path != NULL);
    WA_CHECK_TEXT(path, strlen(path), expected);
    free(path);
}

static void test_flightbox_suffix_stripped_for_the_cryptainer_formats(void)
{
    /* A trailing .flightbox, in any letter case, is a typed suffix for every format (CLI specification section 3.3,
     * review finding C-PAR-2); at most one typed suffix is stripped */
#if WA_DOCUMENT_FORMAT_CBOR_ENABLED
    wa_test_check_cryptainer_path("clip.FLIGHTBOX", WA_DOCUMENT_FORMAT_CBOR, "clip.crypt.cbor");
    wa_test_check_cryptainer_path("clip.flightbox", WA_DOCUMENT_FORMAT_CBOR, "clip.crypt.cbor");
    wa_test_check_cryptainer_path("clip.crypt.flightbox", WA_DOCUMENT_FORMAT_CBOR, "clip.crypt.crypt.cbor");
#endif
#if WA_DOCUMENT_FORMAT_JSON_ENABLED
    wa_test_check_cryptainer_path("clip.FLIGHTBOX", WA_DOCUMENT_FORMAT_JSON, "clip.crypt.json");
    wa_test_check_cryptainer_path("clip.flightbox", WA_DOCUMENT_FORMAT_JSON, "clip.crypt.json");
#endif
}

static void wa_test_check_flightbox_path(const char *basename, const char *expected)
{
    char *path = wa_tool_build_flightbox_path(basename);
    if (expected == NULL) {
        WA_CHECK(path == NULL);
    } else {
        WA_REQUIRE(path != NULL);
        WA_CHECK_TEXT(path, strlen(path), expected);
    }
    free(path);
}

static void test_colons_in_output_file_names(void)
{
    /* On Windows, "name:stream" names an NTFS alternate data stream, and "C:clip" a path relative to the current
     * directory of a drive: a colon in the file name is refused (CLI specification section 3.3, step 3) */
#if defined(_WIN32)
    wa_test_check_flightbox_path("ab:c", NULL);
    wa_test_check_flightbox_path("rec_20:43.flightbox", NULL);
    wa_test_check_flightbox_path("name:stream:$DATA", NULL);
    wa_test_check_flightbox_path("C:clip", NULL);
    wa_test_check_flightbox_path("dir\\ab:c", NULL);
    wa_test_check_flightbox_path("C:\\records\\clip", "C:\\records\\clip.flightbox");
    wa_test_check_flightbox_path("\\\\?\\C:\\records\\clip", "\\\\?\\C:\\records\\clip.flightbox");
    WA_CHECK(wa_tool_build_cryptainer_path("ab:c", WA_DOCUMENT_FORMAT_JSON) == NULL);
#else
    /* An ordinary character of file names on POSIX systems */
    wa_test_check_flightbox_path("ab:c", "ab:c.flightbox");
    wa_test_check_flightbox_path("rec_20:43.flightbox", "rec_20:43.flightbox");
    wa_test_check_flightbox_path("dir\\ab:c", "dir\\ab:c.flightbox");
#endif
    wa_test_check_flightbox_path("di:r/clip", "di:r/clip.flightbox"); /* A colon in the directory part */
}

int main(void)
{
    WA_RUN_TEST(test_names_in_nfc);
    WA_RUN_TEST(test_invalid_utf8_names_kept);
    WA_RUN_TEST(test_only_last_path_component_normalized);
    WA_RUN_TEST(test_cryptainer_names_from_nfd_basenames);
    WA_RUN_TEST(test_flightbox_suffix_stripped_for_the_cryptainer_formats);
    WA_RUN_TEST(test_colons_in_output_file_names);
    return wa_test_finish();
}
