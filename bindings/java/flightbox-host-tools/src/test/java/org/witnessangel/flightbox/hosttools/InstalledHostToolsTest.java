// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * The installed start scripts ({@code installDist}), run as the interop suite runs them, by the JVM of {@code
 * JAVA_HOME} (JDK 11 here: the options of JDK 17 and later must be ignored), with the test-support library of their
 * {@code lib} directory. The interop suite checks the outputs against wacryptolib and the other builds.
 */
public class InstalledHostToolsTest {
    private static final boolean IS_WINDOWS =
            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");

    private static File binDirectory;
    private static String javaHome;
    private static byte[] validProfile;

    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @BeforeClass
    public static void findInstallation() throws IOException {
        binDirectory = new File(System.getProperty("wa.flightbox.host.tools.dir"));
        javaHome = System.getProperty("wa.flightbox.host.tools.java.home");
        String samples = new String(
                Files.readAllBytes(new File(System.getProperty("wa.flightbox.device.profile.samples")).toPath()),
                StandardCharsets.UTF_8);
        Matcher sample = Pattern.compile("\"name\": \"corpus_2026_current_01\",\\s*\"cbor\": \"([0-9a-f]+)\"")
                .matcher(samples);
        assertTrue("sample corpus_2026_current_01", sample.find());
        validProfile = decodeHex(sample.group(1));
    }

    private static byte[] decodeHex(String hex) {
        byte[] bytes = new byte[hex.length() / 2];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) Integer.parseInt(hex.substring(2 * index, 2 * index + 2), 16);
        }
        return bytes;
    }

    /** The exit code, stdout and stderr of a tool. */
    private static final class Run {
        final int exitCode;
        final String stdout;
        final String stderr;

        Run(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }

        @Override
        public String toString() {
            return "exit " + exitCode + ", stdout " + stdout + ", stderr " + stderr;
        }
    }

    private Run run(String tool, File workingDirectory, String... arguments) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(new File(binDirectory, IS_WINDOWS ? tool + ".bat" : tool).getAbsolutePath());
        command.addAll(Arrays.asList(arguments));
        ProcessBuilder builder = new ProcessBuilder(command).directory(workingDirectory);
        builder.environment().put("JAVA_HOME", javaHome);
        builder.environment().remove("JAVA_OPTS");
        File stderrFile = temporaryFolder.newFile();
        builder.redirectError(stderrFile);
        Process process = builder.start();
        process.getOutputStream().close();
        byte[] stdout = readAll(process.getInputStream());
        int exitCode = process.waitFor();
        return new Run(
                exitCode,
                new String(stdout, StandardCharsets.UTF_8),
                new String(Files.readAllBytes(stderrFile.toPath()), StandardCharsets.UTF_8));
    }

    private static byte[] readAll(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int length;
        while ((length = input.read(buffer)) >= 0) {
            output.write(buffer, 0, length);
        }
        return output.toByteArray();
    }

    private static List<String> listFiles(File directory) {
        String[] names = directory.list();
        List<String> sorted = new ArrayList<>(Arrays.asList(names == null ? new String[0] : names));
        java.util.Collections.sort(sorted);
        return sorted;
    }

    @Test
    public void theDriverReportsTheJavaImplementationAndItsSubcommands() throws Exception {
        Run run = run("wa_flightbox_test_driver", temporaryFolder.getRoot(), "build-info");
        assertEquals(run.toString(), 0, run.exitCode);
        assertEquals(
                "{\"implementation\": \"java\", \"backend\": \"RUSTCRYPTO\", \"document_formats\": [\"json\", \"cbor\"],"
                        + " \"subcommands\": [\"build-info\", \"load-profile\", \"encrypt-cryptainer\"],"
                        + " \"status\": \"WA_STATUS_OK\"}",
                run.stdout.trim());
        // No warning of the JVM about native access or unknown options
        assertEquals("", run.stderr);

        Run usage = run("wa_flightbox_test_driver", temporaryFolder.getRoot(), "cbor-decode", "a0");
        assertEquals(usage.toString(), 2, usage.exitCode);
        assertTrue(usage.stderr, usage.stderr.startsWith("Usage: wa_flightbox_test_driver"));
    }

    @Test
    public void theDriverLoadsProfilesAndEncryptsDeterministically() throws Exception {
        File directory = temporaryFolder.newFolder();
        Files.write(directory.toPath().resolve("profile.cbor"), validProfile);
        Files.write(directory.toPath().resolve("truncated.cbor"), Arrays.copyOf(validProfile, 40));
        Files.write(directory.toPath().resolve("payload.bin"), new byte[10000]);

        Run loaded = run("wa_flightbox_test_driver", directory, "load-profile", "profile.cbor");
        assertEquals(loaded.toString(), "{\"status\": \"WA_STATUS_OK\", \"location\": \"\"}", loaded.stdout.trim());
        Run refused = run("wa_flightbox_test_driver", directory, "load-profile", "truncated.cbor");
        assertEquals(
                refused.toString(),
                "{\"status\": \"WA_STATUS_DECODING_ERROR\", \"location\": \"\"}",
                refused.stdout.trim());

        List<byte[]> outputs = new ArrayList<>();
        for (String seed : new String[] {"5", "5", "6"}) {
            Run encrypted = run(
                    "wa_flightbox_test_driver", directory, "encrypt-cryptainer", "--profile", "profile.cbor",
                    "--input", "payload.bin", "--output-cryptainer", "out.crypt.cbor", "--output-payload",
                    "out.crypt.cbor.payload", "--format", "cbor", "--chunk-size", "4093", "--seed", seed);
            assertEquals(encrypted.toString(), "{\"status\": \"WA_STATUS_OK\", \"location\": \"\"}", encrypted.stdout.trim());
            outputs.add(Files.readAllBytes(directory.toPath().resolve("out.crypt.cbor")));
            outputs.add(Files.readAllBytes(directory.toPath().resolve("out.crypt.cbor.payload")));
        }
        assertArrayEquals(outputs.get(0), outputs.get(2));
        assertArrayEquals(outputs.get(1), outputs.get(3));
        assertFalse(Arrays.equals(outputs.get(0), outputs.get(4)));
        assertFalse(Arrays.equals(outputs.get(1), outputs.get(5)));
    }

    @Test
    public void theCliWritesOffloadedCryptainersAndReplacesThemOnlyWhenForced() throws Exception {
        File directory = temporaryFolder.newFolder();
        Path profile = directory.toPath().resolve("profile.cbor");
        Files.write(profile, validProfile);
        Files.write(directory.toPath().resolve("input.bin"), "first recording ".getBytes(StandardCharsets.UTF_8));

        Run first = run("wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "profile.cbor", "--format", "cbor");
        assertEquals(first.toString(), 0, first.exitCode);
        assertEquals(Arrays.asList("input.bin.crypt.cbor", "input.bin.crypt.cbor.payload"), Arrays.asList(first.stdout.trim().split("\\R")));
        byte[] firstPayload = Files.readAllBytes(directory.toPath().resolve("input.bin.crypt.cbor.payload"));

        Run refused = run("wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "profile.cbor", "--format", "cbor");
        assertEquals(refused.toString(), 1, refused.exitCode);
        assertTrue(refused.stderr, refused.stderr.contains("input.bin.crypt.cbor already exists (use --force to overwrite it)"));

        Run forced = run(
                "wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "profile.cbor", "--format", "cbor", "--force");
        assertEquals(forced.toString(), 0, forced.exitCode);
        assertFalse(Arrays.equals(firstPayload, Files.readAllBytes(directory.toPath().resolve("input.bin.crypt.cbor.payload"))));
        assertEquals(
                Arrays.asList("input.bin", "input.bin.crypt.cbor", "input.bin.crypt.cbor.payload", "profile.cbor"),
                listFiles(directory));

        Run invalid = run("wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "input.bin", "-o", "other");
        assertEquals(invalid.toString(), 1, invalid.exitCode);
        assertTrue(invalid.stderr, invalid.stderr.startsWith("Error: invalid device profile: "));

        Run usage = run("wa_flightbox_encrypt_file_cli", directory, "input.bin");
        assertEquals(usage.toString(), 2, usage.exitCode);
        assertTrue(usage.stderr, usage.stderr.contains("an input file and a profile (-p) are required"));
        assertEquals(
                Arrays.asList("input.bin", "input.bin.crypt.cbor", "input.bin.crypt.cbor.payload", "profile.cbor"),
                listFiles(directory));
    }
}
