// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNotNull;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Test;

/**
 * Runs the Java example of the README (ReadmeExample, scenario "Offloaded encryption into streams" of the Java spec)
 * and checks that the README shows it. The outputs are kept with a manifest.json for
 * ports/bindings/tests/test_binding_outputs_decryption.py when BindingOutputs has a directory.
 */
public final class ReadmeExampleTest {
    private static final String PROFILE_NAME = "synthetic_all_payload_algos";

    private static File newDirectory() throws IOException {
        File directory = File.createTempFile("readme-example-", "");
        assertTrue(directory.delete() && directory.mkdir());
        return directory;
    }

    private static void write(File file, byte[] bytes) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file)) {
            output.write(bytes);
        }
    }

    private static void deleteTree(File root) {
        File[] children = root.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteTree(child);
            }
        }
        root.delete();
    }

    @Test
    public void theExampleWritesACryptainerAndItsPayloadFile() throws Exception {
        File kept = BindingOutputs.directory();
        File directory = kept != null ? kept : newDirectory();
        File scratch = newDirectory();
        try {
            File profileFile = new File(scratch, "profile.cbor");
            write(profileFile, TestData.goldenProfile(PROFILE_NAME));
            byte[] payload = TestData.generatedPayload(300_000);
            File recordingFile = new File(scratch, "recording.bin");
            write(recordingFile, payload);

            File cryptainerFile = ReadmeExample.encryptRecording(profileFile, recordingFile, directory, "java_example");

            assertEquals(new File(directory, "java_example.crypt.cbor"), cryptainerFile);
            File payloadFile = new File(directory, "java_example.crypt.cbor.payload");
            assertTrue(payloadFile.length() >= payload.length);
            int firstByte;
            try (FileInputStream input = new FileInputStream(cryptainerFile)) {
                firstByte = input.read();
            }
            // A WA-CBOR document is a map
            assertEquals(0xa0, firstByte & 0xe0);
            if (kept != null) {
                BindingOutputs.keepFiles(
                        "java_readme_example",
                        PROFILE_NAME,
                        cryptainerFile.getName(),
                        payloadFile.getName(),
                        "ascii",
                        payload);
            }
        } finally {
            deleteTree(scratch);
            if (kept == null) {
                deleteTree(directory);
            }
        }
    }

    @Test
    public void aRefusedProfileLeavesNoFile() throws Exception {
        File directory = newDirectory();
        try {
            File profileFile = new File(directory, "profile.cbor");
            write(profileFile, new byte[] {0x01, 0x02});
            File recordingFile = new File(directory, "recording.bin");
            write(recordingFile, TestData.generatedPayload(10));
            try {
                ReadmeExample.encryptRecording(profileFile, recordingFile, directory, "refused");
                fail("a refused profile must throw");
            } catch (IllegalArgumentException error) {
                assertTrue(String.valueOf(error.getMessage()), error.getCause() instanceof FlightboxException);
            }
            assertFalse(new File(directory, "refused.crypt.cbor").exists());
            assertFalse(new File(directory, "refused.crypt.cbor.payload").exists());
        } finally {
            deleteTree(directory);
        }
    }

    /** The Java block of the README is the method compiled and run here, from its signature to the end of the class. */
    @Test
    public void theReadmeShowsThisExample() throws Exception {
        String readmePath = System.getProperty("wa.flightbox.readme");
        String examplePath = System.getProperty("wa.flightbox.readme.example");
        // Not set on Android, where the sources are not at hand
        assumeNotNull(readmePath, examplePath);
        String readme = new String(Files.readAllBytes(new File(readmePath).toPath()), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
        Matcher matcher = Pattern.compile("```java\n(.*?)```", Pattern.DOTALL).matcher(readme);
        assertTrue("no Java block in the README", matcher.find());
        String block = matcher.group(1);
        String source = new String(Files.readAllBytes(new File(examplePath).toPath()), StandardCharsets.UTF_8)
                .replace("\r\n", "\n");
        int start = source.indexOf("    static File encryptRecording(");
        int end = source.lastIndexOf("}\n");
        assertTrue(start >= 0 && end > start);
        // The method is shown without its class, dedented by 4 spaces
        String method = source.substring(start, end).replaceAll("(?m)^    ", "");
        assertEquals(method, block);
    }
}
