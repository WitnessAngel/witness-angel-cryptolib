// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.witnessangel.flightbox.DocumentFormat;

/** The naming and parsing rules shared with the C and Rust tools, as their own unit tests check them. */
public class HostToolsTest {
    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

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

    /** "Caf\u00e9" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD). */
    private static final String NFC_CAFE = "Caf\u00e9";

    private static final String NFD_CAFE = "Cafe\u0301";

    @Test
    public void namesAreConvertedToNfc() {
        String[][] cases = {
            {NFD_CAFE, NFC_CAFE},
            {NFC_CAFE, NFC_CAFE},
            {"recording.bin", "recording.bin"},
            {"", ""},
            {"\u1112\u1161\u11ab", "\ud55c"}, // Hangul conjoining jamo
            {"Tie\u0302\u0301ng Vie\u0323\u0302t", "Ti\u1ebfng Vi\u1ec7t"}, // Stacked marks of Vietnamese
            {"\ufb01le\u00b2", "\ufb01le\u00b2"}, // NFC, not NFKC
            {NFD_CAFE + "\ud800", NFD_CAFE + "\ud800"}, // Unpaired surrogate: kept as given
        };
        for (String[] pair : cases) {
            assertEquals(pair[0], pair[1], HostTools.nfcName(pair[0]));
        }
    }

    @Test
    public void onlyTheLastPathComponentIsConvertedToNfc() {
        String nfdDirectory = "Re\u0301p";
        assertEquals(NFC_CAFE, HostTools.pathWithNfcName(NFD_CAFE));
        assertEquals(nfdDirectory + "/" + NFC_CAFE, HostTools.pathWithNfcName(nfdDirectory + "/" + NFD_CAFE));
        assertEquals("/abs/" + nfdDirectory + "/x", HostTools.pathWithNfcName("/abs/" + nfdDirectory + "/x"));
        assertEquals(nfdDirectory + "/", HostTools.pathWithNfcName(nfdDirectory + "/"));
        String expectedBackslashedPath = File.separatorChar == '\\'
                ? nfdDirectory + "\\" + NFC_CAFE
                : "R\u00e9p\\" + NFC_CAFE; // A backslash is part of a name outside Windows
        assertEquals(expectedBackslashedPath, HostTools.pathWithNfcName(nfdDirectory + "\\" + NFD_CAFE));
        // Normalized first, then the cryptainer suffix is stripped in any letter case
        assertEquals(
                NFC_CAFE + ".crypt.cbor",
                HostTools.buildCryptainerPath(HostTools.pathWithNfcName(NFD_CAFE + ".CRYPT"), DocumentFormat.CBOR));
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

    /**
     * On Windows, a colon in the file name of an output basename would name an NTFS alternate data stream ({@code
     * ab:c}) or a path relative to the current directory of a drive ({@code C:clip}): both are refused (section 3.3,
     * step 3, of the CLI specification), a colon in the directory part being left to the system. Elsewhere a colon is
     * part of the name.
     */
    @Test
    public void colonsInTheFileNameAreRefusedOnWindowsOnly() {
        boolean isWindows = File.separatorChar == '\\';
        for (String basename : new String[] {"ab:c", "dir\\ab:c", "dir/ab:c", "C:clip", "C:clip.crypt", "ab:c.FLIGHTBOX"}) {
            for (DocumentFormat format : DocumentFormat.values()) {
                String cryptainerPath = HostTools.buildCryptainerPath(basename, format);
                if (isWindows) {
                    assertNull(basename, cryptainerPath);
                } else {
                    assertNotNull(basename, cryptainerPath);
                }
            }
            String flightboxFilePath = HostTools.buildFlightboxFilePath(basename);
            if (isWindows) {
                assertNull(basename, flightboxFilePath);
            } else {
                assertNotNull(basename, flightboxFilePath);
            }
        }
        if (!isWindows) {
            assertEquals("ab:c.crypt.cbor", HostTools.buildCryptainerPath("ab:c.crypt", DocumentFormat.CBOR));
            assertEquals("ab:c.flightbox", HostTools.buildFlightboxFilePath("ab:c"));
        }
        assertEquals("C:\\dir\\clip.flightbox", HostTools.buildFlightboxFilePath("C:\\dir\\clip"));
        assertEquals("C:/dir/clip.crypt.cbor", HostTools.buildCryptainerPath("C:/dir/clip.Crypt", DocumentFormat.CBOR));
        assertEquals("d:ir/clip.flightbox", HostTools.buildFlightboxFilePath("d:ir/clip"));
    }

    /**
     * The read-only attribute of Windows, refused by the tools for a file they would replace or delete, is seen on
     * regular files only, not on a directory or a missing path; POSIX systems have no such attribute, so a file
     * without write permission is not read-only in this sense.
     */
    @Test
    public void readOnlyRegularFilesAreThoseWithTheWindowsAttribute() throws IOException {
        Path directory = temporaryFolder.newFolder().toPath();
        Path file = directory.resolve("file");
        Files.write(file, "content".getBytes(StandardCharsets.UTF_8));
        Path subdirectory = Files.createDirectory(directory.resolve("subdirectory"));
        assertFalse(HostTools.isReadOnlyRegularFile(file));
        assertFalse(HostTools.isReadOnlyRegularFile(subdirectory));
        assertFalse(HostTools.isReadOnlyRegularFile(directory.resolve("missing")));
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("r--r--r--"));
            assertFalse(HostTools.isReadOnlyRegularFile(file));
            return;
        }
        Files.setAttribute(file, "dos:readonly", true);
        Files.setAttribute(subdirectory, "dos:readonly", true);
        try {
            assertTrue(HostTools.isReadOnlyRegularFile(file));
            assertFalse(HostTools.isReadOnlyRegularFile(subdirectory));
        } finally {
            Files.setAttribute(file, "dos:readonly", false);
            Files.setAttribute(subdirectory, "dos:readonly", false);
        }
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
