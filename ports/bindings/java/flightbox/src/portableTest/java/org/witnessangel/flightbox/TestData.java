// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * The fixtures of the tests, as class path resources on the JVM and on Android: the shared golden cases
 * (ports/bindings/golden_parity_cases/cases.json) and the device profile samples of the Rust library
 * (ports/reimplementations/rust/test_vectors/device_profile_samples.json), plus the metadata samples of the interop
 * suite.
 */
final class TestData {
    private static @Nullable List<GoldenCase> goldenCases;
    private static @Nullable List<Map<String, @Nullable Object>> deviceProfileSamples;

    private TestData() {}

    /** A golden case of ports/bindings/golden_parity_cases/cases.json. */
    static final class GoldenCase {
        final String name;
        final String profileName;
        final byte[] profileCbor;
        final byte[] payload;
        final int[] chunkSizes;
        final byte @Nullable [] metadataCbor;
        final @Nullable Object metadataDescription;
        final @Nullable String metadataName;
        final DocumentFormat documentFormat;
        final boolean offloaded;
        final long seed;
        final long startTime;
        final byte[] cryptainer;
        final byte[] payloadCiphertext;
        /** The whole flightbox file of a flightbox file case, whose cryptainer is the tail; null for the others. */
        final byte @Nullable [] flightboxFile;

        GoldenCase(Map<String, @Nullable Object> fields) {
            name = (String) fields.get("name");
            profileName = name.substring(0, name.indexOf('/'));
            profileCbor = base64((String) fields.get("profile_cbor_base64"));
            payload = base64((String) fields.get("payload_base64"));
            List<@Nullable Object> sizes = TestJson.asArray(fields.get("chunk_sizes"));
            chunkSizes = new int[sizes.size()];
            for (int index = 0; index < chunkSizes.length; index++) {
                chunkSizes[index] = ((Long) sizes.get(index)).intValue();
            }
            String metadataBase64 = (String) fields.get("metadata_cbor_base64");
            metadataCbor = metadataBase64 == null ? null : base64(metadataBase64);
            metadataDescription = fields.get("metadata_description");
            metadataName = (String) fields.get("metadata_name");
            documentFormat = "cbor".equals(fields.get("document_format")) ? DocumentFormat.CBOR : DocumentFormat.EXTENDED_JSON;
            offloaded = Boolean.TRUE.equals(fields.get("offloaded"));
            seed = (Long) fields.get("seed");
            startTime = (Long) fields.get("start_time");
            cryptainer = base64((String) fields.get("cryptainer_base64"));
            payloadCiphertext = base64((String) fields.get("payload_ciphertext_base64"));
            String flightboxFileHex = (String) fields.get("flightbox_file_hex");
            flightboxFile = flightboxFileHex == null ? null : hex(flightboxFileHex);
        }

        @Override
        public String toString() {
            return name;
        }
    }

    static synchronized List<GoldenCase> goldenCases() {
        if (goldenCases == null) {
            List<GoldenCase> cases = new ArrayList<>();
            for (Object item : TestJson.asArray(TestJson.parse(resourceText("golden_cases.json")))) {
                cases.add(new GoldenCase(TestJson.asObject(item)));
            }
            goldenCases = Collections.unmodifiableList(cases);
        }
        return goldenCases;
    }

    /** The profile names of the golden cases, which are profile names of the interop suite. */
    static List<String> goldenProfileNames() {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        for (GoldenCase goldenCase : goldenCases()) {
            names.add(goldenCase.profileName);
        }
        return new ArrayList<>(names);
    }

    static byte[] goldenProfile(String profileName) {
        for (GoldenCase goldenCase : goldenCases()) {
            if (goldenCase.profileName.equals(profileName)) {
                return goldenCase.profileCbor;
            }
        }
        throw new IllegalArgumentException("no golden case of the profile " + profileName);
    }

    static synchronized List<Map<String, @Nullable Object>> deviceProfileSamples() {
        if (deviceProfileSamples == null) {
            List<Map<String, @Nullable Object>> samples = new ArrayList<>();
            for (Object item : TestJson.asArray(TestJson.parse(resourceText("device_profile_samples.json")))) {
                samples.add(TestJson.asObject(item));
            }
            deviceProfileSamples = Collections.unmodifiableList(samples);
        }
        return deviceProfileSamples;
    }

    /** A device profile sample of the Rust library, such as {@code ciphertext_signature}. */
    static byte[] deviceProfileSample(String name) {
        for (Map<String, @Nullable Object> sample : deviceProfileSamples()) {
            if (name.equals(sample.get("name"))) {
                return hex((String) sample.get("cbor"));
            }
        }
        throw new IllegalArgumentException("no device profile sample " + name);
    }

    /** The metadata sample "ascii" of the interop suite. */
    static Map<String, @Nullable Object> asciiMetadata() {
        Map<String, @Nullable Object> metadata = new LinkedHashMap<>();
        metadata.put("device_id", "fb-07");
        metadata.put("sequence", 42);
        metadata.put("negative", -(1L << 40));
        metadata.put("flags", Arrays.asList(true, false, null));
        metadata.put("recording_uid", UUID.fromString("12345678-1234-4234-8234-123456789abc"));
        metadata.put("raw", new byte[] {0x00, 0x01, (byte) 0xfe, (byte) 0xff});
        metadata.put("empty", new LinkedHashMap<String, Object>());
        return metadata;
    }

    /** The metadata sample "non_ascii" of the interop suite. */
    static Map<String, @Nullable Object> nonAsciiMetadata() {
        Map<String, @Nullable Object> inner = new LinkedHashMap<>();
        inner.put("tags", Arrays.asList("ü", "π", ""));
        inner.put("count", 0);
        Map<String, @Nullable Object> metadata = new LinkedHashMap<>();
        metadata.put("label", "Café — 東京 🚁");
        metadata.put("été", inner);
        metadata.put("quote\"and\\backslash\n", "\u007f\u0001");
        return metadata;
    }

    /** The Java tree of a metadata description of the golden cases. */
    static @Nullable Object metadataTree(@Nullable Object description) {
        Map<String, @Nullable Object> node = TestJson.asObject(description);
        String type = (String) node.get("type");
        switch (type) {
            case "null":
                return null;
            case "boolean":
                return node.get("value");
            case "integer":
                return Long.parseLong((String) node.get("value"));
            case "text":
                return node.get("value");
            case "bytes":
                return base64((String) node.get("base64"));
            case "uuid":
                return UUID.fromString((String) node.get("value"));
            case "array": {
                List<@Nullable Object> items = new ArrayList<>();
                for (Object item : TestJson.asArray(node.get("items"))) {
                    items.add(metadataTree(item));
                }
                return items;
            }
            case "map": {
                Map<String, @Nullable Object> map = new LinkedHashMap<>();
                for (Object entry : TestJson.asArray(node.get("entries"))) {
                    Map<String, @Nullable Object> fields = TestJson.asObject(entry);
                    map.put((String) fields.get("key"), metadataTree(fields.get("value")));
                }
                return map;
            }
            default:
                throw new IllegalArgumentException("unknown metadata description type " + type);
        }
    }

    /** A payload of counter bytes, the same for a size in every run. */
    static byte[] generatedPayload(int size) {
        byte[] payload = new byte[size];
        for (int index = 0; index < size; index++) {
            payload[index] = (byte) (index * 131 + (index >>> 9) * 7 + 3);
        }
        return payload;
    }

    static byte[] resourceBytes(String name) {
        try (InputStream input = TestData.class.getResourceAsStream(name)) {
            if (input == null) {
                throw new IllegalStateException("no test resource " + name + " next to " + TestData.class.getName());
            }
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[65536];
            int length;
            while ((length = input.read(buffer)) > 0) {
                output.write(buffer, 0, length);
            }
            return output.toByteArray();
        } catch (IOException error) {
            throw new IllegalStateException(error);
        }
    }

    static String resourceText(String name) {
        return new String(resourceBytes(name), StandardCharsets.UTF_8);
    }

    /** Base64 decoding: java.util.Base64 is API level 26 on Android. */
    static byte[] base64(@Nullable String text) {
        if (text == null) {
            return new byte[0];
        }
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        ByteArrayOutputStream output = new ByteArrayOutputStream(text.length() * 3 / 4);
        int buffer = 0;
        int bits = 0;
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character == '=') {
                break;
            }
            int value = alphabet.indexOf(character);
            if (value < 0) {
                throw new IllegalArgumentException("invalid base64 character " + character);
            }
            buffer = (buffer << 6) | value;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                output.write((buffer >> bits) & 0xff);
            }
        }
        return output.toByteArray();
    }

    static byte[] hex(@Nullable String text) {
        if (text == null) {
            return new byte[0];
        }
        byte[] bytes = new byte[text.length() / 2];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) Integer.parseInt(text.substring(2 * index, 2 * index + 2), 16);
        }
        return bytes;
    }

    static String sha256Hex(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            String text = new BigInteger(1, digest).toString(16);
            StringBuilder padded = new StringBuilder();
            for (int index = text.length(); index < 64; index++) {
                padded.append('0');
            }
            return padded.append(text).toString();
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
    }

    static byte[] concatenate(byte[]... parts) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            output.write(part, 0, part.length);
        }
        return output.toByteArray();
    }
}
