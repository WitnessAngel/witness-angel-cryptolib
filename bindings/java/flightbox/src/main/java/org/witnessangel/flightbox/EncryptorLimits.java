// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import org.jspecify.annotations.Nullable;

/**
 * The run-time limits of a device profile, immutable: each {@code withX} method returns a new value. The native layer
 * checks them when the profile is loaded, and refuses values outside its ranges with the invalid-argument status.
 */
public final class EncryptorLimits {
    private static final EncryptorLimits DEFAULTS = new EncryptorLimits(8, 64, 4096);

    private final int maxKeyCipherNestingDepth;
    private final int maxCborNestingDepth;
    private final int maxRsaModulusBits;

    private EncryptorLimits(int maxKeyCipherNestingDepth, int maxCborNestingDepth, int maxRsaModulusBits) {
        this.maxKeyCipherNestingDepth = maxKeyCipherNestingDepth;
        this.maxCborNestingDepth = maxCborNestingDepth;
        this.maxRsaModulusBits = maxRsaModulusBits;
    }

    /**
     * The defaults of the native layer.
     *
     * @return key cipher nesting 8, CBOR nesting 64, RSA moduli of 4096 bits at most
     */
    public static EncryptorLimits defaults() {
        return DEFAULTS;
    }

    /**
     * The maximum nesting depth of key cipher layers in the cryptoconf.
     *
     * @return the depth
     */
    public int getMaxKeyCipherNestingDepth() {
        return maxKeyCipherNestingDepth;
    }

    /**
     * The maximum nesting depth of WA-CBOR items, in the profile and in metadata.
     *
     * @return the depth
     */
    public int getMaxCborNestingDepth() {
        return maxCborNestingDepth;
    }

    /**
     * The maximum size of the RSA moduli of trustee keys.
     *
     * @return the size in bits
     */
    public int getMaxRsaModulusBits() {
        return maxRsaModulusBits;
    }

    /**
     * A copy with another maximum key cipher nesting depth.
     *
     * @param depth the new depth
     * @return the new limits
     */
    public EncryptorLimits withMaxKeyCipherNestingDepth(int depth) {
        return new EncryptorLimits(depth, maxCborNestingDepth, maxRsaModulusBits);
    }

    /**
     * A copy with another maximum WA-CBOR nesting depth.
     *
     * @param depth the new depth
     * @return the new limits
     */
    public EncryptorLimits withMaxCborNestingDepth(int depth) {
        return new EncryptorLimits(maxKeyCipherNestingDepth, depth, maxRsaModulusBits);
    }

    /**
     * A copy with another maximum RSA modulus size.
     *
     * @param bits the new size in bits
     * @return the new limits
     */
    public EncryptorLimits withMaxRsaModulusBits(int bits) {
        return new EncryptorLimits(maxKeyCipherNestingDepth, maxCborNestingDepth, bits);
    }

    @Override
    public boolean equals(@Nullable Object other) {
        if (!(other instanceof EncryptorLimits)) {
            return false;
        }
        EncryptorLimits limits = (EncryptorLimits) other;
        return maxKeyCipherNestingDepth == limits.maxKeyCipherNestingDepth
                && maxCborNestingDepth == limits.maxCborNestingDepth
                && maxRsaModulusBits == limits.maxRsaModulusBits;
    }

    @Override
    public int hashCode() {
        return (maxKeyCipherNestingDepth * 31 + maxCborNestingDepth) * 31 + maxRsaModulusBits;
    }

    @Override
    public String toString() {
        return "EncryptorLimits(maxKeyCipherNestingDepth=" + maxKeyCipherNestingDepth + ", maxCborNestingDepth="
                + maxCborNestingDepth + ", maxRsaModulusBits=" + maxRsaModulusBits + ")";
    }
}
