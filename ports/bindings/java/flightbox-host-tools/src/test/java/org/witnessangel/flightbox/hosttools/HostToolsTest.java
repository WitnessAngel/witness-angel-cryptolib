// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;
import org.witnessangel.flightbox.DocumentFormat;

/** The naming and parsing rules shared with the C and Rust tools, as their own unit tests check them. */
public class HostToolsTest {
    @Test
    public void cryptainerPathsFollowTheNamingOfTheSpecification() {
        String[][] cases = {
            {"clip.mp4", "clip.mp4"},
            {"Clip.CRYPT", "Clip"},
            {"dir/clip.crypt.json", "dir/clip"},
            {"clip.Crypt.CBOR", "clip"},
            {"clip.crypt.crypt", "clip.crypt"},
            {"clip.json", "clip.json"},
            {"Clip.FlightBox", "Clip"},
            {"clip.flightbox.crypt", "clip.flightbox"},
        };
        for (DocumentFormat format : DocumentFormat.values()) {
            for (String[] pair : cases) {
                assertEquals(pair[0], pair[1] + format.getCryptainerSuffix(), HostTools.buildCryptainerPath(pair[0], format));
            }
            for (String basename : new String[] {"", ".crypt", "dir/", "dir\\", "dir/.crypt.cbor", ".flightbox"}) {
                assertNull(basename, HostTools.buildCryptainerPath(basename, format));
            }
        }
        assertEquals("clip.crypt.cbor.payload", HostTools.buildPayloadPath("clip.crypt.cbor"));
    }

    @Test
    public void flightboxFilePathsAreNamedAsCryptainerPathsAre() {
        String[][] cases = {
            {"recording.bin", "recording.bin.flightbox"},
            {"Clip.FLIGHTBOX", "Clip.flightbox"},
            {"dir/clip.Crypt.Json", "dir/clip.flightbox"},
            {"clip.flightbox.flightbox", "clip.flightbox.flightbox"},
        };
        for (String[] pair : cases) {
            assertEquals(pair[0], pair[1], HostTools.buildFlightboxFilePath(pair[0]));
        }
        for (String basename : new String[] {"", ".FlightBox", "dir/", "dir\\.flightbox"}) {
            assertNull(basename, HostTools.buildFlightboxFilePath(basename));
        }
        assertEquals("clip.flightbox~", HostTools.buildTemporaryFilePath("clip.flightbox"));
    }

    @Test
    public void formatsAndNumbersAreParsedAsTheCToolsDo() {
        assertEquals(DocumentFormat.EXTENDED_JSON, HostTools.parseDocumentFormat("JSON"));
        assertEquals(DocumentFormat.CBOR, HostTools.parseDocumentFormat("cbor"));
        assertNull(HostTools.parseDocumentFormat("yaml"));
        assertNull(HostTools.parseDocumentFormat("json "));
        // Not ASCII: the long s is "S" once upper-cased by String.equalsIgnoreCase
        assertNull(HostTools.parseDocumentFormat("jſon"));

        assertEquals(Long.valueOf(7), HostTools.parseUnsigned("007"));
        assertEquals(Long.valueOf(-1), HostTools.parseUnsigned("18446744073709551615"));
        for (String invalid : new String[] {"", "-1", "+5", " 5", "5 ", "0x10", "18446744073709551616"}) {
            assertNull(invalid, HostTools.parseUnsigned(invalid));
        }

        assertEquals(Integer.valueOf(1), FlightboxEncryptFileCli.parseChunkSize("1"));
        assertEquals(Integer.valueOf(1 << 30), FlightboxEncryptFileCli.parseChunkSize("1073741824"));
        for (String invalid : new String[] {"0", "1073741825", "99999999999999999999999", "-1", ""}) {
            assertNull(invalid, FlightboxEncryptFileCli.parseChunkSize(invalid));
        }
    }
}
