// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.text.Normalizer;
import java.util.Arrays;
import org.jspecify.annotations.Nullable;
import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

/** The file helper (tasks 4.9 and 8.2): naming, exclusive creation, order, renaming, and no partial files. */
public class CryptainerFilesTest {
    private File directory = new File(".");

    @Before
    public void createDirectory() throws IOException {
        // java.nio.file is API level 26 on Android: a temporary directory made from a temporary file
        File file = File.createTempFile("wa-flightbox-files-", "");
        assertTrue(file.delete());
        assertTrue(file.mkdir());
        directory = file;
    }

    @After
    public void deleteDirectory() {
        File[] children = directory.listFiles();
        if (children != null) {
            for (File child : children) {
                assertTrue(child.delete());
            }
        }
        assertTrue(directory.delete());
    }

    private static byte[] read(File file) throws IOException {
        try (InputStream input = new FileInputStream(file)) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[65536];
            int length;
            while ((length = input.read(buffer)) > 0) {
                output.write(buffer, 0, length);
            }
            return output.toByteArray();
        }
    }

    private String[] listing() {
        String[] names = directory.list();
        Arrays.sort(names);
        return names;
    }

    @Test
    public void basenamesAreNormalizedInAnyLetterCase() {
        // Scenario "Normalization and file name" of the flightbox-encryptor-api spec
        assertEquals("Clip", CryptainerFiles.normalizeCryptainerBasename("Clip.CRYPT.JSON"));
        assertEquals("Clip.crypt.cbor", CryptainerFiles.cryptainerFileName(
                CryptainerFiles.normalizeCryptainerBasename("Clip.CRYPT.JSON"), DocumentFormat.CBOR));
        assertEquals("Clip", CryptainerFiles.normalizeCryptainerBasename("Clip.crypt.Cbor"));
        assertEquals("Clip", CryptainerFiles.normalizeCryptainerBasename("Clip.Crypt"));
        assertEquals("Clip", CryptainerFiles.normalizeCryptainerBasename("Clip"));
        assertEquals("Clip.mp4", CryptainerFiles.normalizeCryptainerBasename("Clip.mp4"));
        assertEquals("Clip.crypt.json.payload", CryptainerFiles.normalizeCryptainerBasename("Clip.crypt.json.payload"));
        // One suffix only is removed, and nothing is refused
        assertEquals("Clip.crypt", CryptainerFiles.normalizeCryptainerBasename("Clip.crypt.crypt"));
        assertEquals("", CryptainerFiles.normalizeCryptainerBasename(".crypt.cbor"));
        assertEquals("", CryptainerFiles.normalizeCryptainerBasename(""));
        assertEquals("dir/Clip", CryptainerFiles.normalizeCryptainerBasename("dir/Clip.crypt"));
        // Scenario "Flightbox file name" of the flightbox-encryptor-api spec
        assertEquals("Clip", CryptainerFiles.normalizeCryptainerBasename("Clip.FlightBox"));
        assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName(
                CryptainerFiles.normalizeCryptainerBasename("Clip.FlightBox")));
        assertEquals("Clip.flightbox", CryptainerFiles.normalizeCryptainerBasename("Clip.flightbox.flightbox"));
        assertEquals("Clip.flightbox~", CryptainerFiles.normalizeCryptainerBasename("Clip.flightbox~"));
    }

    @Test
    public void flightboxFileNamesStripSuffixesInAnyLetterCase() {
        assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName("Clip"));
        assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName("Clip.FLIGHTBOX"));
        assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName("Clip.Crypt.Json"));
        assertEquals("Clip.flightbox", CryptainerFiles.flightboxFileName("Clip.crypt.cbor"));
        assertEquals("Clip.crypt.json", CryptainerFiles.cryptainerFileName("Clip.FlightBox", DocumentFormat.EXTENDED_JSON));
        assertEquals("Clip.mp4.flightbox", CryptainerFiles.flightboxFileName("Clip.mp4"));
        for (String refused : new String[] {"", ".flightbox", ".FLIGHTBOX", "dir/Clip", "dir" + File.separator + "Clip"}) {
            assertThrows(refused, IllegalArgumentException.class, () -> CryptainerFiles.flightboxFileName(refused));
        }
    }

    @Test
    public void cryptainerFileNamesStripSuffixesInAnyLetterCase() {
        assertEquals("Clip.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.CRYPT", DocumentFormat.CBOR));
        assertEquals("Clip.crypt.json", CryptainerFiles.cryptainerFileName("Clip.CRYPT", DocumentFormat.EXTENDED_JSON));
        assertEquals("Clip.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.Crypt.Json", DocumentFormat.CBOR));
        assertEquals("Clip.crypt.json", CryptainerFiles.cryptainerFileName("Clip.crypt.CBOR", DocumentFormat.EXTENDED_JSON));
        assertEquals("Clip.crypt.json", CryptainerFiles.cryptainerFileName("Clip", DocumentFormat.EXTENDED_JSON));
        assertEquals("Clip.mp4.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.mp4", DocumentFormat.CBOR));
        // One suffix only is stripped
        assertEquals("Clip.crypt.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.crypt.crypt", DocumentFormat.CBOR));
        assertEquals("Clip.payload.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.payload", DocumentFormat.CBOR));
        for (String refused : new String[] {"", ".crypt", ".CRYPT.JSON", "dir/Clip", "dir" + File.separator + "Clip"}) {
            assertThrows(refused, IllegalArgumentException.class,
                    () -> CryptainerFiles.cryptainerFileName(refused, DocumentFormat.CBOR));
        }
    }

    private void assertFileExistsError(IOException error, String fileName) {
        String path = new File(directory, fileName).getPath();
        assertEquals(path + ": already exists", error.getMessage());
        if (TestEnvironment.hasJavaNioFile()) {
            assertEquals("java.nio.file.FileAlreadyExistsException", error.getClass().getName());
        } else {
            assertSame(IOException.class, error.getClass());
        }
    }

    @Test
    public void theFileExistsErrorIsFileAlreadyExistsException() {
        IOException error = CryptainerFiles.fileExistsError(new File("Clip.crypt.json"));
        assertEquals("Clip.crypt.json: already exists", error.getMessage());
        assertEquals(TestEnvironment.hasJavaNioFile() ? "java.nio.file.FileAlreadyExistsException" : "java.io.IOException",
                error.getClass().getName());
    }

    /** A payload source checking, at its end, that the payload file exists and the cryptainer file does not yet. */
    private static final class OrderCheckingSource extends InputStream {
        private final ByteArrayInputStream payload;
        private final File payloadFile;
        private final File cryptainerFile;
        boolean checkedAtEnd;

        OrderCheckingSource(byte[] payload, File payloadFile, File cryptainerFile) {
            this.payload = new ByteArrayInputStream(payload);
            this.payloadFile = payloadFile;
            this.cryptainerFile = cryptainerFile;
        }

        @Override
        public int read() {
            throw new UnsupportedOperationException();
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            int count = payload.read(target, offset, length);
            if (count < 0 && !checkedAtEnd) {
                checkedAtEnd = true;
                assertTrue(payloadFile.exists());
                assertFalse(cryptainerFile.exists());
            }
            return count;
        }
    }

    /** "Caf\u00e9" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD). */
    private static final String NFC_CAFE = "Caf\u00e9";

    private static final String NFD_CAFE = "Cafe\u0301";

    @Test
    public void cryptainerFileNamesAreInNfc() {
        assertEquals(NFC_CAFE + ".crypt.cbor", CryptainerFiles.cryptainerFileName(NFD_CAFE + ".CRYPT", DocumentFormat.CBOR));
        assertEquals(NFC_CAFE + ".crypt.json", CryptainerFiles.cryptainerFileName(NFC_CAFE, DocumentFormat.EXTENDED_JSON));
        assertEquals("\ud55c.crypt.cbor", CryptainerFiles.cryptainerFileName("\u1112\u1161\u11ab", DocumentFormat.CBOR));
        assertEquals("Ti\u1ebfng Vi\u1ec7t", CryptainerFiles.nfcName("Tie\u0302\u0301ng Vie\u0323\u0302t"));
        assertEquals("\ufb01le\u00b2", CryptainerFiles.nfcName("\ufb01le\u00b2")); // NFC, not NFKC
        assertEquals("\ud83d\ude00" + NFC_CAFE, CryptainerFiles.nfcName("\ud83d\ude00" + NFD_CAFE)); // A surrogate pair
        // An unpaired surrogate: used as given, never partially normalized
        assertEquals(NFD_CAFE + "\ud800", CryptainerFiles.nfcName(NFD_CAFE + "\ud800"));
        assertEquals("\udc00" + NFD_CAFE, CryptainerFiles.nfcName("\udc00" + NFD_CAFE));
    }

    /** "Izmir" with a capital dotted I, U+0130, which lowercases to "i" followed by U+0307, two UTF-16 units. */
    private static final String IZMIR = "\u0130zmir";

    /**
     * Scenarios "Non-ASCII letter before the suffix", "Non-ASCII letter inside a suffix" and "Normalized basename in
     * NFC" of the Java spec: suffixes are matched folding ASCII letters only, and the result is in NFC.
     */
    @Test
    public void basenameSuffixesAreMatchedInAsciiLetterCase() {
        assertEquals(IZMIR, CryptainerFiles.normalizeCryptainerBasename(IZMIR + ".crypt"));
        assertEquals(IZMIR, CryptainerFiles.normalizeCryptainerBasename(IZMIR + ".CRYPT.CBOR"));
        assertEquals("Stra\u00dfe", CryptainerFiles.normalizeCryptainerBasename("Stra\u00dfe.Flightbox"));
        // A non-ASCII letter never matches the ASCII letter of a suffix (U+0130, U+0131)
        assertEquals("Clip.FL\u0130GHTBOX", CryptainerFiles.normalizeCryptainerBasename("Clip.FL\u0130GHTBOX"));
        assertEquals("Clip.fl\u0131ghtbox", CryptainerFiles.normalizeCryptainerBasename("Clip.fl\u0131ghtbox"));
        assertEquals(IZMIR + ".crypt.cbor", CryptainerFiles.cryptainerFileName(IZMIR + ".crypt", DocumentFormat.CBOR));
        assertEquals(IZMIR + ".flightbox", CryptainerFiles.flightboxFileName(IZMIR + ".crypt"));
        assertEquals("Clip.crypt.cbor", CryptainerFiles.cryptainerFileName("Clip.FLIGHTBOX", DocumentFormat.CBOR));
        // The public helper returns the NFC form of the basename
        assertEquals(NFC_CAFE, CryptainerFiles.normalizeCryptainerBasename(NFD_CAFE + ".crypt"));
    }

    /** Scenario "Non-ASCII letter before the suffix" of the Java spec, through the files written. */
    @Test
    public void filesOfBasenamesWithLongerLowercaseLettersLoseTheirSuffix() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            EncryptedFiles files = CryptainerFiles.encryptToFiles(
                    profile,
                    null,
                    TestEnvironment.options(DocumentFormat.CBOR),
                    new ByteArrayInputStream(TestData.generatedPayload(1000)),
                    directory,
                    IZMIR + ".crypt",
                    CryptainerLayout.OFFLOADED);
            assertEquals(new File(directory, IZMIR + ".crypt.cbor"), files.getCryptainerFile());
            assertEquals(new File(directory, IZMIR + ".crypt.cbor.payload"), files.getPayloadFile());
        }
        String[] names = listing();
        for (int index = 0; index < names.length; ++index) {
            // The JVM of macOS creates files under decomposed names (NFD), whatever the names it is given
            names[index] = Normalizer.normalize(names[index], Normalizer.Form.NFC);
        }
        assertArrayEquals(new String[] {IZMIR + ".crypt.cbor", IZMIR + ".crypt.cbor.payload"}, names);
    }

    /** Scenario "Java helper called with an NFD basename": the directory, in NFD too, is used as given. */
    @Test
    public void filesGetNfcNamesInTheGivenDirectory() throws Exception {
        File nfdDirectory = new File(directory, "Re\u0301pertoire");
        assertTrue(nfdDirectory.mkdir());
        // A JVM that cannot encode non-ASCII file names (a POSIX JVM under the C locale, sun.jnu.encoding
        // ANSI_X3.4-1968) creates "Re??pertoire" instead: the scenario needs non-ASCII file names
        Assume.assumeTrue(
                "the JVM cannot encode non-ASCII file names (sun.jnu.encoding "
                        + System.getProperty("sun.jnu.encoding") + ")",
                Arrays.asList(directory.list()).contains("Re\u0301pertoire"));
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            EncryptedFiles files = CryptainerFiles.encryptToFiles(
                    profile,
                    null,
                    TestEnvironment.options(DocumentFormat.EXTENDED_JSON),
                    new ByteArrayInputStream(TestData.generatedPayload(1000)),
                    nfdDirectory,
                    NFD_CAFE,
                    CryptainerLayout.INLINE);
            File cryptainerFile = files.getCryptainerFile();
            assertEquals(new File(nfdDirectory, NFC_CAFE + ".crypt.json"), cryptainerFile);
            String[] names = nfdDirectory.list();
            if (names.length == 1 && System.getProperty("os.name", "").startsWith("Mac")) {
                // The JVM of macOS creates files under decomposed names (NFD), whatever the names it is given
                names[0] = Normalizer.normalize(names[0], Normalizer.Form.NFC);
            }
            assertArrayEquals(new String[] {NFC_CAFE + ".crypt.json"}, names);
            assertTrue(cryptainerFile.delete());
        }
        assertTrue(nfdDirectory.delete());
    }

    /** Scenario "Files written in order" of the Java spec, the outputs being decrypted by wacryptolib. */
    @Test
    public void filesAreWrittenPayloadFirst() throws Exception {
        File outputs = BindingOutputs.directory();
        File target = outputs == null ? directory : new File(outputs, "files");
        assertTrue(target.isDirectory() || target.mkdirs());
        byte[] payload = TestData.generatedPayload(200000);
        File expectedCryptainer = new File(target, "Clip.crypt.cbor");
        File expectedPayload = new File(target, "Clip.crypt.cbor.payload");
        OrderCheckingSource source = new OrderCheckingSource(payload, expectedPayload, expectedCryptainer);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            EncryptedFiles files = CryptainerFiles.encryptToFiles(
                    profile,
                    CryptainerMetadata.of(TestData.asciiMetadata()),
                    TestEnvironment.options(DocumentFormat.CBOR),
                    source,
                    target,
                    "Clip.CRYPT",
                    CryptainerLayout.OFFLOADED);
            File cryptainerFile = files.getCryptainerFile();
            assertEquals(expectedCryptainer, cryptainerFile);
            assertEquals(expectedPayload, files.getPayloadFile());
            assertTrue(source.checkedAtEnd);
            assertTrue(expectedPayload.length() + " bytes", expectedPayload.length() >= payload.length);
            assertTrue(cryptainerFile.length() > 0);
            if (outputs != null) {
                BindingOutputs.keepFiles(
                        "files_clip_cbor_offloaded",
                        TestEnvironment.CORPUS_PROFILE_NAME,
                        "files/Clip.crypt.cbor",
                        "files/Clip.crypt.cbor.payload",
                        "ascii",
                        payload);
            }

            EncryptedFiles inline = CryptainerFiles.encryptToFiles(
                    profile, null, EncryptorOptions.defaults(), new ByteArrayInputStream(payload), target, "Inline",
                    CryptainerLayout.INLINE);
            assertEquals(new File(target, "Inline.crypt.json"), inline.getCryptainerFile());
            assertNull(inline.getPayloadFile());
            assertFalse(new File(target, "Inline.crypt.json.payload").exists());
            if (outputs != null) {
                BindingOutputs.keepFiles(
                        "files_inline_json", TestEnvironment.CORPUS_PROFILE_NAME, "files/Inline.crypt.json", null, null,
                        payload);
            }
        }
    }

    /** Scenario "No partial files" of the Java spec, in every layout. */
    @Test
    public void aFailingSourceLeavesNoFile() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (CryptainerLayout layout : CryptainerLayout.values()) {
                IOException sourceError = new IOException("source failed midway");
                InputStream failing = new InputStream() {
                    private int remaining = 150000;

                    @Override
                    public int read() throws IOException {
                        throw sourceError;
                    }

                    @Override
                    public int read(byte[] target, int offset, int length) throws IOException {
                        if (remaining <= 0) {
                            throw sourceError;
                        }
                        int count = Math.min(length, remaining);
                        Arrays.fill(target, offset, offset + count, (byte) 7);
                        remaining -= count;
                        return count;
                    }
                };
                assertSame(sourceError, assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                        profile, null, EncryptorOptions.defaults(), failing, directory, "partial", layout)));
                assertArrayEquals(new String[0], listing());
            }
            // A refusal of the metadata by the native layer, after the payload file is created, and before the
            // flightbox file is
            for (CryptainerLayout layout : new CryptainerLayout[] {CryptainerLayout.OFFLOADED, CryptainerLayout.FLIGHTBOX_FILE}) {
                FlightboxException refusal = assertThrows(FlightboxException.class, () -> CryptainerFiles.encryptToFiles(
                        profile,
                        CryptainerMetadata.fromWaCbor(new byte[] {(byte) 0x80}),
                        EncryptorOptions.defaults(),
                        new ByteArrayInputStream(new byte[10]),
                        directory,
                        "refused",
                        layout));
                assertSame(FlightboxStatus.INVALID_PROFILE, refusal.getStatus());
                assertArrayEquals(new String[0], listing());
            }
        }
    }

    /**
     * Scenario "Existing output refused" of the Java spec, and "Existing cryptainer file" of the flightbox-encryptor-api
     * spec: a {@code FileAlreadyExistsException}, except on Android below API level 26, which lacks the class.
     */
    @Test
    public void existingOutputsAreRefusedBeforeEncrypting() throws Exception {
        File existingCryptainer = new File(directory, "Clip.crypt.json");
        try (FileOutputStream output = new FileOutputStream(existingCryptainer)) {
            output.write(new byte[] {1, 2, 3});
        }
        InputStream unread = new InputStream() {
            @Override
            public int read() {
                throw new AssertionError("the source was read");
            }

            @Override
            public int read(byte[] target, int offset, int length) {
                throw new AssertionError("the source was read");
            }
        };
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (CryptainerLayout layout : new CryptainerLayout[] {CryptainerLayout.OFFLOADED, CryptainerLayout.INLINE}) {
                IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                        profile, null, EncryptorOptions.defaults(), unread, directory, "Clip.crypt", layout));
                assertFileExistsError(error, "Clip.crypt.json");
            }
            assertArrayEquals(new String[] {"Clip.crypt.json"}, listing());
            assertArrayEquals(new byte[] {1, 2, 3}, read(existingCryptainer));

            // An existing payload file alone also refuses an offloaded encryption, and not an inline one
            assertTrue(existingCryptainer.delete());
            File existingPayload = new File(directory, "Clip.crypt.cbor.payload");
            assertTrue(existingPayload.createNewFile());
            IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                    profile, null, TestEnvironment.options(DocumentFormat.CBOR), unread, directory, "Clip",
                    CryptainerLayout.OFFLOADED));
            assertFileExistsError(error, "Clip.crypt.cbor.payload");
            assertEquals(0, existingPayload.length());
            CryptainerFiles.encryptToFiles(
                    profile, null, TestEnvironment.options(DocumentFormat.CBOR), new ByteArrayInputStream(new byte[5]),
                    directory, "Clip", CryptainerLayout.INLINE);
            assertArrayEquals(new String[] {"Clip.crypt.cbor", "Clip.crypt.cbor.payload"}, listing());
            assertEquals(0, existingPayload.length());
        }
    }

    /** A payload source checking, at its end, the files of the directory, then running an action. */
    private static final class ListingSource extends InputStream {
        private final ByteArrayInputStream payload;
        private final File listedDirectory;
        private final String[] expectedListing;
        private final @Nullable Runnable actionAtEnd;
        boolean checkedAtEnd;

        ListingSource(byte[] payload, File listedDirectory, String[] expectedListing, @Nullable Runnable actionAtEnd) {
            this.payload = new ByteArrayInputStream(payload);
            this.listedDirectory = listedDirectory;
            this.expectedListing = expectedListing;
            this.actionAtEnd = actionAtEnd;
        }

        @Override
        public int read() {
            throw new UnsupportedOperationException();
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            int count = payload.read(target, offset, length);
            if (count < 0 && !checkedAtEnd) {
                checkedAtEnd = true;
                String[] names = listedDirectory.list();
                Arrays.sort(names);
                assertArrayEquals(expectedListing, names);
                if (actionAtEnd != null) {
                    actionAtEnd.run();
                }
            }
            return count;
        }
    }

    /**
     * Scenario "Flightbox file of the helper" of the flightbox-encryptor-api spec: written under the {@code ~} name,
     * then renamed, whatever the document format of the options; the file is decrypted by wacryptolib through the
     * binding outputs.
     */
    @Test
    public void flightboxFilesAreWrittenUnderTheTemporaryName() throws Exception {
        File outputs = BindingOutputs.directory();
        File target = outputs == null ? directory : new File(outputs, "flightbox_files");
        assertTrue(target.isDirectory() || target.mkdirs());
        byte[] payload = TestData.generatedPayload(200003);
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            ListingSource source = new ListingSource(payload, target, new String[] {"Clip.flightbox~"}, null);
            EncryptedFiles files = CryptainerFiles.encryptToFiles(
                    profile,
                    CryptainerMetadata.of(TestData.asciiMetadata()),
                    EncryptorOptions.defaults(),
                    source,
                    target,
                    "Clip.FlightBox",
                    CryptainerLayout.FLIGHTBOX_FILE);
            String[] names = target.list();
            Arrays.sort(names);
            assertArrayEquals(new String[] {"Clip.flightbox"}, names);
            assertTrue(source.checkedAtEnd);
            assertEquals(new File(target, "Clip.flightbox"), files.getCryptainerFile());
            assertNull(files.getPayloadFile());
            FlightboxFiles.Items items = FlightboxFiles.split(read(files.getCryptainerFile()));
            assertTrue(items.tail != null);
            assertTrue(items.payloadCiphertext().length >= payload.length);
            if (outputs != null) {
                BindingOutputs.keepFiles(
                        "files_clip_flightbox",
                        TestEnvironment.CORPUS_PROFILE_NAME,
                        "flightbox_files/Clip.flightbox",
                        null,
                        "ascii",
                        payload);
            }
        }
    }

    /** An existing final file, or a leftover {@code ~} file, refuses the flightbox file layout before encrypting. */
    @Test
    public void existingFlightboxFilesAreRefusedBeforeEncrypting() throws Exception {
        InputStream unread = new InputStream() {
            @Override
            public int read() {
                throw new AssertionError("the source was read");
            }
        };
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (String existingName : new String[] {"Clip.flightbox", "Clip.flightbox~"}) {
                File existing = new File(directory, existingName);
                try (FileOutputStream output = new FileOutputStream(existing)) {
                    output.write(new byte[] {1, 2, 3});
                }
                IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                        profile, null, EncryptorOptions.defaults(), unread, directory, "Clip",
                        CryptainerLayout.FLIGHTBOX_FILE));
                assertFileExistsError(error, existingName);
                assertArrayEquals(new String[] {existingName}, listing());
                assertArrayEquals(new byte[] {1, 2, 3}, read(existing));
                assertTrue(existing.delete());
            }
        }
    }

    /**
     * Scenario "Final file appearing during the recording" of the flightbox-encryptor-api spec: the renaming refuses
     * it with a file-exists error, leaving it unchanged, and the {@code ~} file is deleted.
     */
    @Test
    public void aFlightboxFileAppearingDuringTheRecordingIsNotReplaced() throws Exception {
        File appearing = new File(directory, "Clip.flightbox");
        ListingSource source = new ListingSource(new byte[70000], directory, new String[] {"Clip.flightbox~"}, () -> {
            try (FileOutputStream output = new FileOutputStream(appearing)) {
                output.write(new byte[] {1, 2, 3});
            } catch (IOException error) {
                throw new AssertionError(error);
            }
        });
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                    profile, null, EncryptorOptions.defaults(), source, directory, "Clip",
                    CryptainerLayout.FLIGHTBOX_FILE));
            assertTrue(source.checkedAtEnd);
            if (TestEnvironment.hasJavaNioFile()) {
                assertEquals("java.nio.file.FileAlreadyExistsException", error.getClass().getName());
            } else {
                assertFileExistsError(error, "Clip.flightbox");
            }
            assertArrayEquals(new String[] {"Clip.flightbox"}, listing());
            assertArrayEquals(new byte[] {1, 2, 3}, read(appearing));
        }
    }
}
