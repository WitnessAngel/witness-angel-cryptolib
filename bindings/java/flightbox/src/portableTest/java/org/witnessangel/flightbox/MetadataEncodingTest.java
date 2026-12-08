// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.Test;

/** The metadata encoder (task 4.8): deterministic WA-CBOR, refusals with their paths, and depth. */
public class MetadataEncodingTest {
    private static byte[] encode(Map<String, ? extends @Nullable Object> metadata) throws FlightboxException {
        return CryptainerMetadata.of(metadata).toWaCbor();
    }

    private static Map<String, @Nullable Object> single(String key, @Nullable Object value) {
        Map<String, @Nullable Object> map = new LinkedHashMap<>();
        map.put(key, value);
        return map;
    }

    private static byte[] bytes(int... values) {
        byte[] bytes = new byte[values.length];
        for (int index = 0; index < values.length; index++) {
            bytes[index] = (byte) values[index];
        }
        return bytes;
    }

    @Test
    public void scalarsHaveTheirShortestForms() throws Exception {
        assertArrayEquals(bytes(0xa0), encode(new HashMap<String, Object>()));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0xf6), encode(single("a", null)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0xf5), encode(single("a", true)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0xf4), encode(single("a", false)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x17), encode(single("a", (byte) 23)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x18, 0x18), encode(single("a", (short) 24)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x19, 0x01, 0x00), encode(single("a", 256)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x1a, 0x00, 0x01, 0x00, 0x00), encode(single("a", 65536)));
        assertArrayEquals(
                bytes(0xa1, 0x61, 0x61, 0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                encode(single("a", Long.MAX_VALUE)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x20), encode(single("a", -1)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x38, 0x18), encode(single("a", -25L)));
        assertArrayEquals(
                bytes(0xa1, 0x61, 0x61, 0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                encode(single("a", Long.MIN_VALUE)));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x62, 0xc3, 0xa9), encode(single("a", "é")));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x43, 0x00, 0x01, 0xff), encode(single("a", bytes(0, 1, 0xff))));
        assertArrayEquals(
                bytes(0xa1, 0x61, 0x61, 0xd8, 0x25, 0x50,
                        0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x42, 0x34, 0x82, 0x34, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc),
                encode(single("a", UUID.fromString("12345678-1234-4234-8234-123456789abc"))));
        assertArrayEquals(
                bytes(0xa1, 0x61, 0x61, 0x83, 0x01, 0x80, 0xa1, 0x61, 0x62, 0x02),
                encode(single("a", Arrays.asList(1, Collections.emptyList(), single("b", 2)))));
        byte[] longText = new byte[300];
        Arrays.fill(longText, (byte) 'x');
        byte[] encodedLongText = encode(single("a", new String(longText, "UTF-8")));
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x79, 0x01, 0x2c), Arrays.copyOf(encodedLongText, 6));
        assertEquals(306, encodedLongText.length);
    }

    @Test
    public void keysAreSortedByTheirEncodedBytesWhateverTheMapOrder() throws Exception {
        String longKey = "k_of_twenty_four_chars__";
        assertEquals(24, longKey.length());
        Map<String, Object> inserted = new LinkedHashMap<>();
        for (String key : new String[] {longKey, "aa", "b", "a", "é", "Z", ""}) {
            inserted.put(key, 0);
        }
        byte[] expected = TestData.concatenate(
                bytes(0xa7, 0x60, 0x00, 0x61, 'Z', 0x00, 0x61, 'a', 0x00, 0x61, 'b', 0x00),
                bytes(0x62, 'a', 'a', 0x00, 0x62, 0xc3, 0xa9, 0x00, 0x78, 24),
                longKey.getBytes("UTF-8"),
                bytes(0x00));
        assertArrayEquals(expected, encode(inserted));
        assertArrayEquals(expected, encode(new TreeMap<>(inserted)));
        assertArrayEquals(expected, encode(new HashMap<>(inserted)));
    }

    @Test
    public void theEncodingIsTakenAtOnceAndCopied() throws Exception {
        Map<String, @Nullable Object> map = single("a", 1);
        CryptainerMetadata metadata = CryptainerMetadata.of(map);
        map.put("b", 2);
        assertArrayEquals(bytes(0xa1, 0x61, 0x61, 0x01), metadata.toWaCbor());
        assertNotSame(metadata.toWaCbor(), metadata.toWaCbor());
        byte[] given = bytes(0xa0);
        CryptainerMetadata fromBytes = CryptainerMetadata.fromWaCbor(given);
        given[0] = 0;
        assertArrayEquals(bytes(0xa0), fromBytes.toWaCbor());
    }

    /** Scenario "Unsupported value type" of the Java spec, and the other refused types. */
    @Test
    public void unsupportedTypesAreRefusedWithTheirPath() {
        Map<String, @Nullable Object> stats = single("ratio", 0.5);
        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class, () -> CryptainerMetadata.of(single("stats", stats)));
        assertTrue(error.getMessage(), error.getMessage().contains("java.lang.Double at stats.ratio"));

        Object[][] refused = {
            {1.5f, "x"},
            {BigInteger.ONE, "x"},
            {'c', "x"},
            {new int[] {1}, "x"},
            {new HashSet<>(Arrays.asList(1)), "x"},
            {new StringBuilder("text"), "x"},
            {Arrays.asList("ok", "ok", new Object()), "x[2]"},
        };
        for (Object[] item : refused) {
            IllegalArgumentException refusal = assertThrows(
                    IllegalArgumentException.class, () -> CryptainerMetadata.of(single("x", item[0])));
            assertTrue(refusal.getMessage(), refusal.getMessage().contains(" at " + item[1] + " ("));
        }
        Map<Object, Object> integerKey = new HashMap<>();
        integerKey.put(1, "one");
        IllegalArgumentException keyError = assertThrows(
                IllegalArgumentException.class, () -> CryptainerMetadata.of(single("nested", Arrays.asList(integerKey))));
        assertTrue(keyError.getMessage(), keyError.getMessage().contains("key of type java.lang.Integer at nested[0]"));
        Map<@Nullable Object, Object> nullKey = new HashMap<>();
        nullKey.put(null, "none");
        IllegalArgumentException nullKeyError = assertThrows(
                IllegalArgumentException.class, () -> CryptainerMetadata.of(single("m", nullKey)));
        assertTrue(nullKeyError.getMessage(), nullKeyError.getMessage().contains("key null at m"));
        IllegalArgumentException surrogate = assertThrows(
                IllegalArgumentException.class, () -> CryptainerMetadata.of(single("s", Arrays.asList("ok", "\ud800"))));
        assertTrue(surrogate.getMessage(), surrogate.getMessage().contains("unpaired surrogate at s[1]"));
        IllegalArgumentException surrogateKey = assertThrows(
                IllegalArgumentException.class, () -> CryptainerMetadata.of(single("bad\udc00", 1)));
        assertTrue(surrogateKey.getMessage(), surrogateKey.getMessage().contains("unpaired surrogate at bad"));
        assertThrows(NullPointerException.class, () -> CryptainerMetadata.of(DeviceProfileTest.nullValue()));
        assertThrows(NullPointerException.class, () -> CryptainerMetadata.fromWaCbor(DeviceProfileTest.nullValue()));
    }

    /** Scenario "Cyclic metadata" of the Java spec. */
    @Test
    public void cyclicMetadataIsTooDeep() {
        Map<String, @Nullable Object> map = new HashMap<>();
        List<@Nullable Object> list = new ArrayList<>();
        list.add(map);
        map.put("list", list);
        FlightboxException error = assertThrows(FlightboxException.class, () -> CryptainerMetadata.of(map));
        assertSame(FlightboxStatus.NESTING_TOO_DEEP, error.getStatus());
        assertEquals("", error.getErrorLocation());
    }

    /** A map nested in lists, {@code levels} containers in all. */
    private static Map<String, @Nullable Object> nested(int levels) {
        Object inner = new ArrayList<>();
        for (int level = 2; level < levels; level++) {
            inner = Collections.singletonList(inner);
        }
        return single("n", inner);
    }

    @Test
    public void sixtyFourLevelsAreEncodedAndSixtyFiveRefused() throws Exception {
        byte[] sixtyFour = encode(nested(64));
        assertEquals(3 + 63, sixtyFour.length);
        assertSame(FlightboxStatus.NESTING_TOO_DEEP,
                assertThrows(FlightboxException.class, () -> CryptainerMetadata.of(nested(65))).getStatus());
        // Far deeper: refused at level 65, without exhausting the stack
        assertSame(FlightboxStatus.NESTING_TOO_DEEP,
                assertThrows(FlightboxException.class, () -> CryptainerMetadata.of(nested(200000))).getStatus());
    }

    /**
     * The native decoder takes the encoder's 64 levels and refuses 65; the library then refuses 64 levels at
     * creation, the metadata map sitting at depth 2 of the cryptainer.
     */
    @Test
    public void theNativeDecoderTakesSixtyFourLevels() throws Exception {
        TestEnvironment.assumeTestSupportBuild();
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            FlightboxTestSupport.checkMetadataDecoding(profile, encode(nested(64)));
            byte[] sixtyFive = TestData.concatenate(bytes(0xa1, 0x61, 'n'), new byte[63], bytes(0x80));
            Arrays.fill(sixtyFive, 3, 3 + 63, (byte) 0x81);
            FlightboxException decoding = assertThrows(
                    FlightboxException.class, () -> FlightboxTestSupport.checkMetadataDecoding(profile, sixtyFive));
            assertSame(FlightboxStatus.NESTING_TOO_DEEP, decoding.getStatus());
            FlightboxException creation = assertThrows(
                    FlightboxException.class,
                    () -> CryptainerEncryptor.createInline(
                            profile, CryptainerMetadata.of(nested(64)), EncryptorOptions.defaults()));
            assertSame(FlightboxStatus.NESTING_TOO_DEEP, creation.getStatus());
            CryptainerEncryptor.createInline(profile, CryptainerMetadata.of(nested(63)), EncryptorOptions.defaults())
                    .close();
        }
    }

    @Test
    public void invalidWaCborMetadataIsRefusedByTheNativeLayer() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            Object[][] cases = {
                {bytes(0xa1, 0x61, 'a'), FlightboxStatus.DECODING_ERROR},
                {bytes(0x80), FlightboxStatus.INVALID_PROFILE},
                {bytes(0xa1, 0x61, 'a', 0xf9, 0x3c, 0x00), FlightboxStatus.UNSUPPORTED_TYPE},
                {bytes(0xa1, 0x01, 0x02), FlightboxStatus.DECODING_ERROR},
            };
            for (Object[] item : cases) {
                byte[] cbor = (byte[]) item[0];
                FlightboxException error = assertThrows(
                        FlightboxException.class,
                        () -> CryptainerEncryptor.createInline(
                                profile, CryptainerMetadata.fromWaCbor(cbor), EncryptorOptions.defaults()));
                assertSame(Arrays.toString(cbor) + ": " + error.getMessage(), item[1], error.getStatus());
            }
        }
    }
}
