/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* The build information, one string literal assembled at compile time from the version, the backend definition and
 * the enabled document formats. */

#include "wa_flightbox/wa_build_information.h"

#include "wa_flightbox/wa_flightbox_config.h"

#if defined(WA_CRYPTO_BACKEND_MBEDTLS)
#define WA_BUILD_INFORMATION_BACKEND "MBEDTLS"
#elif defined(WA_CRYPTO_BACKEND_WOLFCRYPT)
#define WA_BUILD_INFORMATION_BACKEND "WOLFCRYPT"
#else
#error "No crypto backend defined (WA_CRYPTO_BACKEND_MBEDTLS or WA_CRYPTO_BACKEND_WOLFCRYPT)"
#endif

#if WA_DOCUMENT_FORMAT_JSON_ENABLED && WA_DOCUMENT_FORMAT_CBOR_ENABLED
#define WA_BUILD_INFORMATION_DOCUMENT_FORMATS "\"json\",\"cbor\""
#elif WA_DOCUMENT_FORMAT_JSON_ENABLED
#define WA_BUILD_INFORMATION_DOCUMENT_FORMATS "\"json\""
#else
#define WA_BUILD_INFORMATION_DOCUMENT_FORMATS "\"cbor\""
#endif

static const char wa_build_information[] =
    "{\"implementation\":\"c\",\"version\":\"" WA_FLIGHTBOX_VERSION "\",\"backend\":\"" WA_BUILD_INFORMATION_BACKEND
    "\",\"document_formats\":[" WA_BUILD_INFORMATION_DOCUMENT_FORMATS "],\"test_support\":false}";

const char *wa_flightbox_get_build_information(void)
{
    return wa_build_information;
}
