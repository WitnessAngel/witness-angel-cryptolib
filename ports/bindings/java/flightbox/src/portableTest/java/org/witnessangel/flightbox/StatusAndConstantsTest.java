// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

import org.junit.Before;
import org.junit.Test;

/**
 * The statuses, defaults and suffixes of the wrapper against those of the native layer (tasks 4.4 and 4.5), and the
 * immutable values.
 */
public class StatusAndConstantsTest {
    @Before
    public void loadNativeLibrary() {
        NativeLibraryLoader.ensureLoaded();
    }

    @Test
    public void everyStatusHasTheNativeNameAndDescription() {
        FlightboxStatus[] statuses = FlightboxStatus.values();
        assertEquals(17, statuses.length);
        for (int index = 0; index < statuses.length; index++) {
            FlightboxStatus status = statuses[index];
            assertEquals(index + 1, status.getCode());
            assertEquals(status.name(), NativeBridge.statusName(status.getCode()), status.getStatusName());
            assertEquals(status.name(), NativeBridge.statusDescription(status.getCode()), status.getDescription());
            assertEquals("WA_STATUS_" + status.name(), status.getStatusName());
            assertSame(status, FlightboxStatus.fromCode(status.getCode()));
        }
        // Code 0 is success, which is never an exception; codes beyond the table are unknown to the native layer
        assertEquals("WA_STATUS_OK", NativeBridge.statusName(0));
        assertNull(NativeBridge.statusName(18));
        assertNull(NativeBridge.statusDescription(-1));
        assertSame(FlightboxStatus.INTERNAL_ERROR, FlightboxStatus.fromCode(18));
        assertSame(FlightboxStatus.INTERNAL_ERROR, FlightboxStatus.fromCode(0));
    }

    @Test
    public void exceptionsCarryTheirStatusNameDescriptionAndLocation() {
        FlightboxException located = new FlightboxException(7, "cryptoconf.payload_plaintext_signatures");
        assertSame(FlightboxStatus.UNSUPPORTED_SIGNATURE, located.getStatus());
        assertEquals("WA_STATUS_UNSUPPORTED_SIGNATURE", located.getStatusName());
        assertEquals("signatures are not supported by this encryptor", located.getDescription());
        assertEquals("cryptoconf.payload_plaintext_signatures", located.getErrorLocation());
        // The layout of every flightbox implementation: WA_STATUS_<NAME>: <description> (at <location>)
        assertEquals(
                "WA_STATUS_UNSUPPORTED_SIGNATURE: signatures are not supported by this encryptor (at "
                        + "cryptoconf.payload_plaintext_signatures)",
                located.getMessage());
        FlightboxException unlocated = new FlightboxException(16, "");
        assertEquals("", unlocated.getErrorLocation());
        assertEquals("WA_STATUS_WRONG_STATE: call made in the wrong encryptor state", unlocated.getMessage());
        FlightboxException wrongState = FlightboxException.wrongState();
        assertSame(FlightboxStatus.WRONG_STATE, wrongState.getStatus());
        assertNotSame(wrongState, FlightboxException.wrongState());
    }

    @Test
    public void defaultsAreTheNativeOnes() {
        EncryptorLimits limits = EncryptorLimits.defaults();
        assertArrayEquals(
                NativeBridge.defaultEncryptorLimits(),
                new int[] {
                    limits.getMaxKeyCipherNestingDepth(), limits.getMaxCborNestingDepth(), limits.getMaxRsaModulusBits()
                });
        EncryptorOptions options = EncryptorOptions.defaults();
        assertArrayEquals(
                NativeBridge.defaultEncryptorOptions(),
                new int[] {options.getDocumentFormat().getCode(), options.getPayloadProcessingSliceSize()});
        assertSame(DocumentFormat.EXTENDED_JSON, options.getDocumentFormat());
    }

    @Test
    public void suffixesAreTheNativeOnes() {
        for (DocumentFormat format : DocumentFormat.values()) {
            assertEquals(NativeBridge.cryptainerSuffix(format.getCode()), format.getCryptainerSuffix());
        }
        assertEquals(".crypt.json", DocumentFormat.EXTENDED_JSON.getCryptainerSuffix());
        assertEquals(".crypt.cbor", DocumentFormat.CBOR.getCryptainerSuffix());
        assertNull(NativeBridge.cryptainerSuffix(0));
        assertNull(NativeBridge.cryptainerSuffix(3));
        assertEquals(NativeBridge.offloadedPayloadSuffix(), CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX);
        assertEquals(".flightbox", CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX);
        assertEquals(NativeBridge.flightboxFileSuffix(), CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX);
        assertEquals("~", CryptainerEncryptor.TEMPORARY_FILE_SUFFIX);
        assertEquals(NativeBridge.temporaryFileSuffix(), CryptainerEncryptor.TEMPORARY_FILE_SUFFIX);
    }

    @Test
    public void withMethodsReturnChangedCopies() {
        EncryptorLimits defaults = EncryptorLimits.defaults();
        EncryptorLimits changed = defaults.withMaxKeyCipherNestingDepth(9).withMaxCborNestingDepth(32).withMaxRsaModulusBits(8192);
        assertEquals(8, defaults.getMaxKeyCipherNestingDepth());
        assertEquals(64, defaults.getMaxCborNestingDepth());
        assertEquals(4096, defaults.getMaxRsaModulusBits());
        assertEquals(9, changed.getMaxKeyCipherNestingDepth());
        assertEquals(32, changed.getMaxCborNestingDepth());
        assertEquals(8192, changed.getMaxRsaModulusBits());
        assertEquals(defaults, EncryptorLimits.defaults().withMaxCborNestingDepth(64));
        assertEquals(defaults.hashCode(), EncryptorLimits.defaults().withMaxCborNestingDepth(64).hashCode());
        assertNotEquals(defaults, changed);
        assertEquals(
                "EncryptorLimits(maxKeyCipherNestingDepth=9, maxCborNestingDepth=32, maxRsaModulusBits=8192)",
                changed.toString());

        EncryptorOptions options = EncryptorOptions.defaults();
        EncryptorOptions cbor = options.withDocumentFormat(DocumentFormat.CBOR).withPayloadProcessingSliceSize(1024);
        assertSame(DocumentFormat.EXTENDED_JSON, options.getDocumentFormat());
        assertEquals(4096, options.getPayloadProcessingSliceSize());
        assertSame(DocumentFormat.CBOR, cbor.getDocumentFormat());
        assertEquals(1024, cbor.getPayloadProcessingSliceSize());
        assertEquals(options, cbor.withDocumentFormat(DocumentFormat.EXTENDED_JSON).withPayloadProcessingSliceSize(4096));
        assertNotEquals(options, cbor);
    }
}
