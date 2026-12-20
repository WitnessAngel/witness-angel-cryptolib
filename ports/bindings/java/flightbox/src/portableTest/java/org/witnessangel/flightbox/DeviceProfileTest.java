// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.Test;

/** Device profile loading (task 4.5) over the device profile samples of the Rust library, and limits. */
public class DeviceProfileTest {
    @Test
    public void everySampleHasItsExpectedOutcome() throws Exception {
        int validCount = 0;
        Set<FlightboxStatus> seenStatuses = EnumSet.noneOf(FlightboxStatus.class);
        for (Map<String, @Nullable Object> sample : TestData.deviceProfileSamples()) {
            String name = (String) sample.get("name");
            String expectedStatus = (String) sample.get("expected_status");
            byte[] cbor = TestData.hex((String) sample.get("cbor"));
            try (DeviceProfile profile = DeviceProfile.load(cbor)) {
                assertEquals("sample " + name + " was accepted", "WA_STATUS_OK", expectedStatus);
                assertFalse(profile.isClosed());
                validCount++;
            } catch (FlightboxException error) {
                assertTrue(
                        "sample " + name + ": " + error.getMessage() + ", expected " + expectedStatus,
                        error.getStatusName().equals(expectedStatus)
                                || error.getStatusName().equals(sample.get("alternative_status")));
                Object expectedLocation = sample.get("expected_location");
                if (expectedLocation != null) {
                    assertEquals("error location of sample " + name, expectedLocation, error.getErrorLocation());
                }
                seenStatuses.add(error.getStatus());
            }
        }
        assertEquals(148, TestData.deviceProfileSamples().size());
        assertEquals(20, validCount);
        assertTrue(seenStatuses.containsAll(Arrays.asList(
                FlightboxStatus.UNSUPPORTED_FORMAT,
                FlightboxStatus.DECODING_ERROR,
                FlightboxStatus.INVALID_PROFILE,
                FlightboxStatus.UNSUPPORTED_TYPE,
                FlightboxStatus.UNSUPPORTED_SIGNATURE,
                FlightboxStatus.MISSING_PUBLIC_KEY,
                FlightboxStatus.KEY_CONSTRAINT_VIOLATION,
                FlightboxStatus.NESTING_TOO_DEEP)));
    }

    /** Scenario "Status of a rejected profile" of the Java spec. */
    @Test
    public void aSignatureConfIsRefusedWithItsStatusAndLocation() {
        FlightboxException error = assertThrows(
                FlightboxException.class,
                () -> DeviceProfile.load(TestData.deviceProfileSample("ciphertext_signature")));
        assertSame(FlightboxStatus.UNSUPPORTED_SIGNATURE, error.getStatus());
        assertEquals("WA_STATUS_UNSUPPORTED_SIGNATURE", error.getStatusName());
        assertNotNull(error.getErrorLocation());
        assertEquals("cryptoconf.payload_cipher_layers[0].payload_ciphertext_signatures", error.getErrorLocation());
        assertEquals(
                "WA_STATUS_UNSUPPORTED_SIGNATURE: " + FlightboxStatus.UNSUPPORTED_SIGNATURE.getDescription()
                        + " (at cryptoconf.payload_cipher_layers[0].payload_ciphertext_signatures)",
                error.getMessage());
    }

    @Test
    public void limitsAreThoseGivenAtLoading() throws Exception {
        byte[] rsa4096 = TestData.deviceProfileSample("rsa_4096_bits");
        DeviceProfile.load(rsa4096).close();
        FlightboxException error = assertThrows(
                FlightboxException.class,
                () -> DeviceProfile.load(rsa4096, EncryptorLimits.defaults().withMaxRsaModulusBits(3072)));
        assertSame(FlightboxStatus.KEY_CONSTRAINT_VIOLATION, error.getStatus());
        assertEquals("trustee_public_keys[0]", error.getErrorLocation());

        byte[] nineLevels = TestData.deviceProfileSample("key_cipher_nesting_9_levels");
        assertSame(FlightboxStatus.NESTING_TOO_DEEP,
                assertThrows(FlightboxException.class, () -> DeviceProfile.load(nineLevels)).getStatus());
        EncryptorLimits nine = EncryptorLimits.defaults().withMaxKeyCipherNestingDepth(9);
        try (DeviceProfile profile = DeviceProfile.load(nineLevels, nine)) {
            assertEquals(nine, profile.getLimits());
        } catch (FlightboxException otherError) {
            assertNotEquals(otherError.getMessage(), FlightboxStatus.NESTING_TOO_DEEP, otherError.getStatus());
        }

        byte[] nested = TestData.deviceProfileSample("nested_all_layer_kinds");
        try (DeviceProfile profile = DeviceProfile.load(nested)) {
            assertEquals(EncryptorLimits.defaults(), profile.getLimits());
        }
        assertSame(FlightboxStatus.NESTING_TOO_DEEP, assertThrows(FlightboxException.class,
                () -> DeviceProfile.load(nested, EncryptorLimits.defaults().withMaxCborNestingDepth(8))).getStatus());
    }

    @Test
    public void outOfRangeLimitsAreInvalidArguments() {
        byte[] cbor = TestData.deviceProfileSample("minimal_rsa_authenticator");
        EncryptorLimits defaults = EncryptorLimits.defaults();
        for (EncryptorLimits limits : Arrays.asList(
                defaults.withMaxKeyCipherNestingDepth(0),
                defaults.withMaxKeyCipherNestingDepth(65),
                defaults.withMaxKeyCipherNestingDepth(-1),
                defaults.withMaxCborNestingDepth(7),
                defaults.withMaxCborNestingDepth(65),
                defaults.withMaxRsaModulusBits(2040),
                defaults.withMaxRsaModulusBits(4100),
                defaults.withMaxRsaModulusBits(8200))) {
            try {
                DeviceProfile.load(cbor, limits).close();
                fail("accepted " + limits);
            } catch (FlightboxException error) {
                assertSame(limits.toString(), FlightboxStatus.INVALID_ARGUMENT, error.getStatus());
                assertEquals("", error.getErrorLocation());
            }
        }
    }

    @Test
    public void closedProfilesRefuseCreationsAndEncryptorsOutliveTheirProfile() throws Exception {
        DeviceProfile profile = TestEnvironment.loadCorpusProfile();
        CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults());
        profile.close();
        profile.close();
        assertTrue(profile.isClosed());
        assertSame(FlightboxStatus.WRONG_STATE, assertThrows(FlightboxException.class,
                () -> CryptainerEncryptor.createInline(profile, null, EncryptorOptions.defaults())).getStatus());
        try (CryptainerEncryptor open = encryptor) {
            open.encryptChunk(new byte[] {1, 2, 3});
            assertTrue(open.finalizeCryptainer().getDocumentLength() > 0);
        }
    }

    @Test
    public void nullArgumentsAreRefusedBeforeAnyNativeCall() {
        assertThrows(NullPointerException.class, () -> DeviceProfile.load(nullValue()));
        assertThrows(NullPointerException.class,
                () -> DeviceProfile.load(TestData.deviceProfileSample("minimal_rsa_authenticator"), nullValue()));
    }

    /** A null where the API takes none, as a caller ignoring the nullness annotations would pass it. */
    @SuppressWarnings({"unchecked", "TypeParameterUnusedInFormals"})
    static <T> T nullValue() {
        return (T) (Object) null;
    }
}
