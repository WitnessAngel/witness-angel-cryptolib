/* This file is part of Witness Angel Cryptolib
 * SPDX-FileCopyrightText: Copyright Prolifik SARL
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/* Compiles the umbrella header alone, with strict warnings: the public API must be self-contained C99. */

#include "wa_flightbox/wa_flightbox.h"

int main(void)
{
    /* The string macros of the umbrella header, the generated version included; read at run time, since clang
     * refuses (-Wunneeded-internal-declaration) static arrays that only sizeof uses */
    static const char wa_version[] = WA_FLIGHTBOX_VERSION;
    static const char wa_offloaded_payload_suffix[] = WA_OFFLOADED_PAYLOAD_SUFFIX;
    wa_cryptainer_encryptor_options_t options;
    options.platform_hooks = NULL;
    options.document_format = WA_DOCUMENT_FORMAT_BUILD_DEFAULT;
    (void)options;
    return (wa_version[0] != '\0' && wa_offloaded_payload_suffix[0] != '\0') ? (int)WA_STATUS_OK : 1;
}
