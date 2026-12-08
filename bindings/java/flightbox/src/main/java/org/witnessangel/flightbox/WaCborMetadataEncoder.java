// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * The deterministic WA-CBOR encoder of metadata trees (design D12): definite lengths, shortest integer forms, tag 37
 * for UUIDs, and map keys sorted by their encoded bytes, as wacryptolib's {@code dump_to_cbor_bytes} writes them.
 *
 * <p>It refuses only what it cannot encode: other value types and non-{@code String} keys, with an {@link
 * IllegalArgumentException} naming the path of the value, and nesting beyond 64 levels, a cycle included, with the
 * nesting-too-deep exception. Every other rule is applied by the native layer.
 */
final class WaCborMetadataEncoder {
    /** The WA-CBOR maximum nesting depth, the top-level map being at depth 1. */
    static final int MAX_NESTING_DEPTH = 64;

    private static final int MAJOR_UNSIGNED = 0;
    private static final int MAJOR_NEGATIVE = 1;
    private static final int MAJOR_BYTES = 2;
    private static final int MAJOR_TEXT = 3;
    private static final int MAJOR_ARRAY = 4;
    private static final int MAJOR_MAP = 5;
    private static final int MAJOR_TAG = 6;
    private static final int UUID_TAG = 37;

    private WaCborMetadataEncoder() {}

    /** The WA-CBOR bytes of a metadata map. */
    static byte[] encodeMetadata(Map<?, ?> metadata) throws FlightboxException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        encodeValue(output, metadata, "", 1);
        return output.toByteArray();
    }

    private static void encodeValue(ByteArrayOutputStream output, @Nullable Object value, String path, int depth)
            throws FlightboxException {
        if (value == null) {
            output.write(0xf6);
        } else if (value instanceof Boolean) {
            output.write(((Boolean) value) ? 0xf5 : 0xf4);
        } else if (value instanceof Long || value instanceof Integer || value instanceof Short || value instanceof Byte) {
            long integer = ((Number) value).longValue();
            if (integer >= 0) {
                writeHead(output, MAJOR_UNSIGNED, integer);
            } else {
                // -1 - n, as an unsigned 64-bit value: ~integer is never negative here
                writeHead(output, MAJOR_NEGATIVE, ~integer);
            }
        } else if (value instanceof String) {
            byte[] text = utf8((String) value, path);
            writeHead(output, MAJOR_TEXT, text.length);
            output.write(text, 0, text.length);
        } else if (value instanceof byte[]) {
            byte[] bytes = (byte[]) value;
            writeHead(output, MAJOR_BYTES, bytes.length);
            output.write(bytes, 0, bytes.length);
        } else if (value instanceof UUID) {
            UUID uuid = (UUID) value;
            writeHead(output, MAJOR_TAG, UUID_TAG);
            writeHead(output, MAJOR_BYTES, 16);
            ByteBuffer bytes = ByteBuffer.allocate(16);
            bytes.putLong(uuid.getMostSignificantBits());
            bytes.putLong(uuid.getLeastSignificantBits());
            output.write(bytes.array(), 0, 16);
        } else if (value instanceof List) {
            checkDepth(depth);
            List<?> list = (List<?>) value;
            writeHead(output, MAJOR_ARRAY, list.size());
            int index = 0;
            for (Object item : list) {
                encodeValue(output, item, path + "[" + index + "]", depth + 1);
                index++;
            }
        } else if (value instanceof Map) {
            checkDepth(depth);
            encodeMap(output, (Map<?, ?>) value, path, depth);
        } else {
            throw new IllegalArgumentException("unsupported metadata value type " + value.getClass().getName() + " at "
                    + (path.isEmpty() ? "the top level" : path)
                    + " (supported: null, Boolean, Byte, Short, Integer, Long, String, byte[], UUID, List, Map)");
        }
    }

    private static void encodeMap(ByteArrayOutputStream output, Map<?, ?> map, String path, int depth)
            throws FlightboxException {
        List<EncodedEntry> entries = new ArrayList<>(map.size());
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            Object key = entry.getKey();
            if (!(key instanceof String)) {
                throw new IllegalArgumentException("metadata map key "
                        + (key == null ? "null" : "of type " + key.getClass().getName()) + " at "
                        + (path.isEmpty() ? "the top level" : path) + ": keys must be String");
            }
            String keyText = (String) key;
            ByteArrayOutputStream encodedKey = new ByteArrayOutputStream();
            byte[] keyBytes = utf8(keyText, path.isEmpty() ? keyText : path + "." + keyText);
            writeHead(encodedKey, MAJOR_TEXT, keyBytes.length);
            encodedKey.write(keyBytes, 0, keyBytes.length);
            ByteArrayOutputStream encodedValue = new ByteArrayOutputStream();
            encodeValue(encodedValue, entry.getValue(), path.isEmpty() ? keyText : path + "." + keyText, depth + 1);
            entries.add(new EncodedEntry(encodedKey.toByteArray(), encodedValue.toByteArray()));
        }
        Collections.sort(entries);
        writeHead(output, MAJOR_MAP, entries.size());
        for (EncodedEntry entry : entries) {
            output.write(entry.key, 0, entry.key.length);
            output.write(entry.value, 0, entry.value.length);
        }
    }

    private static void checkDepth(int depth) throws FlightboxException {
        // Containers only count: a cyclic structure stops here instead of exhausting the stack
        if (depth > MAX_NESTING_DEPTH) {
            throw new FlightboxException(FlightboxStatus.NESTING_TOO_DEEP, "");
        }
    }

    private static byte[] utf8(String text, String path) {
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8
                    .newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException error) {
            throw new IllegalArgumentException("metadata text with an unpaired surrogate at "
                    + (path.isEmpty() ? "the top level" : path), error);
        }
    }

    /** A head: the major type and its argument, never negative here, in the shortest form. */
    private static void writeHead(ByteArrayOutputStream output, int majorType, long argument) {
        int major = majorType << 5;
        if (argument < 24) {
            output.write(major | (int) argument);
        } else if (argument <= 0xffL) {
            output.write(major | 24);
            output.write((int) argument);
        } else if (argument <= 0xffffL) {
            output.write(major | 25);
            writeBigEndian(output, argument, 2);
        } else if (argument <= 0xffffffffL) {
            output.write(major | 26);
            writeBigEndian(output, argument, 4);
        } else {
            output.write(major | 27);
            writeBigEndian(output, argument, 8);
        }
    }

    private static void writeBigEndian(ByteArrayOutputStream output, long value, int byteCount) {
        for (int shift = (byteCount - 1) * 8; shift >= 0; shift -= 8) {
            output.write((int) (value >>> shift) & 0xff);
        }
    }

    /** A map entry, ordered by its encoded key bytes. */
    private static final class EncodedEntry implements Comparable<EncodedEntry> {
        final byte[] key;
        final byte[] value;

        EncodedEntry(byte[] key, byte[] value) {
            this.key = key;
            this.value = value;
        }

        @Override
        public int compareTo(EncodedEntry other) {
            int length = Math.min(key.length, other.key.length);
            for (int index = 0; index < length; index++) {
                int difference = (key[index] & 0xff) - (other.key[index] & 0xff);
                if (difference != 0) {
                    return difference;
                }
            }
            return key.length - other.key.length;
        }
    }
}
