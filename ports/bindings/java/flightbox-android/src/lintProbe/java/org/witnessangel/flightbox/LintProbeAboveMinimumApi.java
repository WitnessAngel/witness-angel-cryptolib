// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/**
 * Added to the sources only with -Pwa.lintProbe=true: a call to {@code java.util.Base64}, API level 26, outside the
 * desktop loading path, which Android lint must refuse with NewApi (Java spec, "API level check").
 */
final class LintProbeAboveMinimumApi {
    private LintProbeAboveMinimumApi() {}

    static String encode(byte[] bytes) {
        return java.util.Base64.getEncoder().encodeToString(bytes);
    }
}
