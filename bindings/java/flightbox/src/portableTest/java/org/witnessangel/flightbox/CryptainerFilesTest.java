// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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
import java.util.Arrays;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/** The file helper (task 4.9): naming, exclusive creation, order, and no partial files. */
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
            File cryptainerFile = CryptainerFiles.encryptToFiles(
                    profile,
                    CryptainerMetadata.of(TestData.asciiMetadata()),
                    TestEnvironment.options(DocumentFormat.CBOR),
                    source,
                    target,
                    "Clip.CRYPT",
                    true);
            assertEquals(expectedCryptainer, cryptainerFile);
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

            File inline = CryptainerFiles.encryptToFiles(
                    profile, null, EncryptorOptions.defaults(), new ByteArrayInputStream(payload), target, "Inline", false);
            assertEquals(new File(target, "Inline.crypt.json"), inline);
            assertFalse(new File(target, "Inline.crypt.json.payload").exists());
            if (outputs != null) {
                BindingOutputs.keepFiles(
                        "files_inline_json", TestEnvironment.CORPUS_PROFILE_NAME, "files/Inline.crypt.json", null, null,
                        payload);
            }
        }
    }

    /** Scenario "No partial files" of the Java spec, offloaded and inline. */
    @Test
    public void aFailingSourceLeavesNoFile() throws Exception {
        try (DeviceProfile profile = TestEnvironment.loadCorpusProfile()) {
            for (boolean offloaded : new boolean[] {true, false}) {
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
                        profile, null, EncryptorOptions.defaults(), failing, directory, "partial", offloaded)));
                assertArrayEquals(new String[0], listing());
            }
            // A refusal of the metadata by the native layer, after the payload file is created
            FlightboxException refusal = assertThrows(FlightboxException.class, () -> CryptainerFiles.encryptToFiles(
                    profile,
                    CryptainerMetadata.fromWaCbor(new byte[] {(byte) 0x80}),
                    EncryptorOptions.defaults(),
                    new ByteArrayInputStream(new byte[10]),
                    directory,
                    "refused",
                    true));
            assertSame(FlightboxStatus.INVALID_PROFILE, refusal.getStatus());
            assertArrayEquals(new String[0], listing());
        }
    }

    /** Scenario "Existing output refused" of the Java spec. */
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
            for (boolean offloaded : new boolean[] {true, false}) {
                IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                        profile, null, EncryptorOptions.defaults(), unread, directory, "Clip.crypt", offloaded));
                assertTrue(error.getMessage(), error.getMessage().endsWith("Clip.crypt.json already exists"));
            }
            assertArrayEquals(new String[] {"Clip.crypt.json"}, listing());
            assertArrayEquals(new byte[] {1, 2, 3}, read(existingCryptainer));

            // An existing payload file alone also refuses an offloaded encryption, and not an inline one
            assertTrue(existingCryptainer.delete());
            File existingPayload = new File(directory, "Clip.crypt.cbor.payload");
            assertTrue(existingPayload.createNewFile());
            IOException error = assertThrows(IOException.class, () -> CryptainerFiles.encryptToFiles(
                    profile, null, TestEnvironment.options(DocumentFormat.CBOR), unread, directory, "Clip", true));
            assertTrue(error.getMessage(), error.getMessage().endsWith("Clip.crypt.cbor.payload already exists"));
            assertEquals(0, existingPayload.length());
            CryptainerFiles.encryptToFiles(
                    profile, null, TestEnvironment.options(DocumentFormat.CBOR), new ByteArrayInputStream(new byte[5]),
                    directory, "Clip", false);
            assertArrayEquals(new String[] {"Clip.crypt.cbor", "Clip.crypt.cbor.payload"}, listing());
            assertEquals(0, existingPayload.length());
        }
    }
}
