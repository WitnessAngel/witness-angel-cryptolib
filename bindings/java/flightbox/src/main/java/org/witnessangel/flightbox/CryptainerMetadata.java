// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The metadata of a cryptainer, stored in clear in its {@code cryptainer_metadata} field, as WA-CBOR bytes given to
 * the native layer (design D12).
 *
 * <p>{@link #of(Map)} encodes a map whose values are, recursively: null, {@code Boolean}, {@code Byte}, {@code
 * Short}, {@code Integer}, {@code Long}, {@code String}, {@code byte[]}, {@code java.util.UUID}, a {@code List} of
 * such values, or a {@code Map} with {@code String} keys of such values. The native layer applies every other rule at
 * creation (a map at the top level, no Extended JSON keyword map, the nesting limit of the profile).
 */
public final class CryptainerMetadata {
    private final byte[] waCbor;

    private CryptainerMetadata(byte[] waCbor) {
        this.waCbor = waCbor;
    }

    /**
     * The metadata of a map, encoded at once: later changes to the map do not change it.
     *
     * @param map the metadata tree
     * @return the metadata
     * @throws IllegalArgumentException for a value of another type, or a non-{@code String} key, naming its path
     *     (such as {@code stats.ratio} or {@code tags[2]})
     * @throws FlightboxException with the nesting-too-deep status, for more than 64 levels of maps and lists,
     *     including through a cycle
     */
    public static CryptainerMetadata of(Map<String, ? extends @Nullable Object> map) throws FlightboxException {
        Objects.requireNonNull(map, "map");
        return new CryptainerMetadata(WaCborMetadataEncoder.encodeMetadata(map));
    }

    /**
     * Metadata already encoded in WA-CBOR, copied and passed unchanged to the native layer, which decodes it.
     *
     * @param waCbor the WA-CBOR bytes of a map
     * @return the metadata
     */
    public static CryptainerMetadata fromWaCbor(byte[] waCbor) {
        Objects.requireNonNull(waCbor, "waCbor");
        return new CryptainerMetadata(waCbor.clone());
    }

    /**
     * The WA-CBOR bytes given to the native layer.
     *
     * @return a copy of the bytes
     */
    public byte[] toWaCbor() {
        return waCbor.clone();
    }

    /** The bytes given to the native layer, not copied. */
    byte[] waCborBytes() {
        return waCbor;
    }
}
