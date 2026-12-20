/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Version and build information: WA_FLIGHTBOX_VERSION follows the CMake project version (WA_TEST_PROJECT_VERSION, given
 * by the test's CMakeLists.txt), and the build information is the exact JSON object of this build. */

#include <string.h>

#include "wa_flightbox/wa_flightbox.h"
#include "wa_minimal_test_harness.h"

#ifndef WA_TEST_PROJECT_VERSION
#error "WA_TEST_PROJECT_VERSION must be defined by the build"
#endif

#if defined(WA_CRYPTO_BACKEND_MBEDTLS)
#define WA_TEST_BACKEND "MBEDTLS"
#elif defined(WA_CRYPTO_BACKEND_WOLFCRYPT)
#define WA_TEST_BACKEND "WOLFCRYPT"
#else
#error "No crypto backend defined"
#endif

#if WA_DOCUMENT_FORMAT_JSON_ENABLED && WA_DOCUMENT_FORMAT_CBOR_ENABLED
#define WA_TEST_DOCUMENT_FORMATS "[\"json\",\"cbor\"]"
#elif WA_DOCUMENT_FORMAT_JSON_ENABLED
#define WA_TEST_DOCUMENT_FORMATS "[\"json\"]"
#else
#define WA_TEST_DOCUMENT_FORMATS "[\"cbor\"]"
#endif

static void test_version_follows_project_version(void)
{
    WA_CHECK_TEXT(WA_FLIGHTBOX_VERSION, strlen(WA_FLIGHTBOX_VERSION), WA_TEST_PROJECT_VERSION);
}

static void test_build_information_of_this_build(void)
{
    const char *build_information = wa_flightbox_get_build_information();
    WA_REQUIRE(build_information != NULL);
    WA_CHECK_TEXT(build_information, strlen(build_information),
                  "{\"implementation\":\"c\",\"version\":\"" WA_TEST_PROJECT_VERSION "\",\"backend\":\"" WA_TEST_BACKEND
                  "\",\"document_formats\":" WA_TEST_DOCUMENT_FORMATS ",\"test_support\":false}");
    /* A static string, the same at every call */
    WA_CHECK(wa_flightbox_get_build_information() == build_information);
}

static void test_offloaded_payload_suffix(void)
{
    WA_CHECK_TEXT(WA_OFFLOADED_PAYLOAD_SUFFIX, strlen(WA_OFFLOADED_PAYLOAD_SUFFIX), ".payload");
}

int main(void)
{
    WA_RUN_TEST(test_version_follows_project_version);
    WA_RUN_TEST(test_build_information_of_this_build);
    WA_RUN_TEST(test_offloaded_payload_suffix);
    return wa_test_finish();
}
