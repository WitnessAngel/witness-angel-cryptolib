// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.InvalidPathException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.witnessangel.flightbox.FlightboxLibrary;

/**
 * The installed start scripts ({@code installDist}), run as the interop suite runs them, by the JVM of {@code
 * JAVA_HOME} (JDK 11 here: the options of JDK 17 and later must be ignored), with the test-support library of their
 * {@code lib} directory. The interop suite checks the outputs against wacryptolib and the other builds.
 */
public class InstalledHostToolsTest {
    private static final boolean IS_WINDOWS =
            System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");

    /**
     * The random_call_count of the Rust test driver for an offloaded WA-CBOR or a flightbox file encryption with the
     * profile corpus_2026_current_01, whatever the seed, the payload and the metadata.
     */
    private static final long OFFLOADED_RANDOM_CALL_COUNT = 5;

    /** The same for an inline Extended JSON cryptainer. */
    private static final long INLINE_EXTENDED_JSON_RANDOM_CALL_COUNT = 9;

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
        final byte[] stdoutBytes;
        final String stdout;
        final String stderr;

        Run(int exitCode, byte[] stdoutBytes, byte[] stderrBytes) {
            this.exitCode = exitCode;
            this.stdoutBytes = stdoutBytes;
            this.stdout = new String(stdoutBytes, StandardCharsets.UTF_8);
            this.stderr = new String(stderrBytes, StandardCharsets.UTF_8);
        }

        @Override
        public String toString() {
            return "exit " + exitCode + ", stdout " + stdout + ", stderr " + stderr;
        }
    }

    private Run run(String tool, File workingDirectory, String... arguments) throws Exception {
        return runWithInput(tool, workingDirectory, null, arguments);
    }

    /** A run of a tool given input on its standard input, nothing when null. */
    private Run runWithInput(String tool, File workingDirectory, byte[] input, String... arguments)
            throws Exception {
        List<String> command = new ArrayList<>();
        command.add(new File(binDirectory, IS_WINDOWS ? tool + ".bat" : tool).getAbsolutePath());
        command.addAll(Arrays.asList(arguments));
        ProcessBuilder builder = new ProcessBuilder(command).directory(workingDirectory);
        builder.environment().put("JAVA_HOME", javaHome);
        builder.environment().remove("JAVA_OPTS");
        File stderrFile = temporaryFolder.newFile();
        builder.redirectError(stderrFile);
        Process process = builder.start();
        // The requests of the batch tests are a few kilobytes, below the capacity of a pipe
        try (OutputStream stdin = process.getOutputStream()) {
            if (input != null) {
                stdin.write(input);
            }
        }
        byte[] stdout = readAll(process.getInputStream());
        int exitCode = process.waitFor();
        return new Run(exitCode, stdout, Files.readAllBytes(stderrFile.toPath()));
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

    /** The output of a successful {@code encrypt-cryptainer}, as the C, Rust and Go drivers print it. */
    private static final Pattern ENCRYPTION_SUCCESS =
            Pattern.compile("\\{\"status\": \"WA_STATUS_OK\", \"location\": \"\", \"random_call_count\": (\\d+)\\}");

    /** The {@code random_call_count} of a successful {@code encrypt-cryptainer}, checking the rest of its output. */
    private static long randomCallCountOfSuccess(Run run) {
        assertEquals(run.toString(), 0, run.exitCode);
        Matcher output = ENCRYPTION_SUCCESS.matcher(run.stdout.trim());
        assertTrue(run.toString(), output.matches());
        return Long.parseLong(output.group(1));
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
        // The build information of the wrapper (capability flightbox-encryptor-api), then the subcommands
        Matcher nativeLibraryVersion =
                Pattern.compile("\"native_library_version\": \"([0-9]+\\.[0-9]+\\.[0-9]+)\"").matcher(run.stdout);
        assertTrue(run.stdout, nativeLibraryVersion.find());
        assertEquals(
                "{\"implementation\": \"java\", \"version\": \"" + FlightboxLibrary.getVersion() + "\","
                        + " \"native_library_version\": \"" + nativeLibraryVersion.group(1) + "\","
                        + " \"backend\": \"RUSTCRYPTO\", \"document_formats\": [\"json\", \"cbor\"],"
                        + " \"test_support\": true,"
                        + " \"subcommands\": [\"build-info\", \"load-profile\", \"encrypt-cryptainer\", \"batch\"],"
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
        List<Long> randomCallCounts = new ArrayList<>();
        for (String seed : new String[] {"5", "5", "6"}) {
            Run encrypted = run(
                    "wa_flightbox_test_driver", directory, "encrypt-cryptainer", "--profile", "profile.cbor",
                    "--input", "payload.bin", "--output-cryptainer", "out.crypt.cbor", "--output-payload",
                    "out.crypt.cbor.payload", "--format", "cbor", "--chunk-size", "4093", "--seed", seed);
            randomCallCounts.add(randomCallCountOfSuccess(encrypted));
            outputs.add(Files.readAllBytes(directory.toPath().resolve("out.crypt.cbor")));
            outputs.add(Files.readAllBytes(directory.toPath().resolve("out.crypt.cbor.payload")));
        }
        assertArrayEquals(outputs.get(0), outputs.get(2));
        assertArrayEquals(outputs.get(1), outputs.get(3));
        assertFalse(Arrays.equals(outputs.get(0), outputs.get(4)));
        assertFalse(Arrays.equals(outputs.get(1), outputs.get(5)));
        // The random calls of the Rust test driver for this profile, whatever the seed
        assertEquals(Arrays.asList(OFFLOADED_RANDOM_CALL_COUNT, OFFLOADED_RANDOM_CALL_COUNT, OFFLOADED_RANDOM_CALL_COUNT),
                randomCallCounts);
    }

    /**
     * {@code encrypt-cryptainer} prints {@code random_call_count} as the C, Rust and Go drivers do: a flightbox file
     * draws as the offloaded WA-CBOR cryptainer of the same arguments, the counts being those of the Rust driver, and a
     * run creating no encryptor draws nothing.
     */
    @Test
    public void theDriverCountsTheRandomCalls() throws Exception {
        File directory = temporaryFolder.newFolder();
        writeDriverInputs(directory);
        String[] common = {"--profile", "profile.cbor", "--input", "payload.bin", "--chunk-size", "17", "--seed", "9"};
        Run flightboxFile = run("wa_flightbox_test_driver", directory, concat(
                new String[] {"encrypt-cryptainer", "--output-flightbox", "out.flightbox", "--metadata",
                    "metadata.cbor"}, common));
        Run offloaded = run("wa_flightbox_test_driver", directory, concat(
                new String[] {"encrypt-cryptainer", "--output-cryptainer", "out.crypt.cbor", "--output-payload",
                    "out.crypt.cbor.payload", "--format", "cbor", "--metadata", "metadata.cbor"}, common));
        Run inline = run("wa_flightbox_test_driver", directory, concat(
                new String[] {"encrypt-cryptainer", "--output-cryptainer", "out.crypt.json", "--format", "json"},
                common));
        assertEquals(OFFLOADED_RANDOM_CALL_COUNT, randomCallCountOfSuccess(flightboxFile));
        assertEquals(OFFLOADED_RANDOM_CALL_COUNT, randomCallCountOfSuccess(offloaded));
        assertEquals(INLINE_EXTENDED_JSON_RANDOM_CALL_COUNT, randomCallCountOfSuccess(inline));

        Run refused = run("wa_flightbox_test_driver", directory, concat(
                new String[] {"encrypt-cryptainer", "--output-flightbox", "refused.flightbox", "--profile",
                    "truncated.cbor"}, Arrays.copyOfRange(common, 2, common.length)));
        assertEquals(refused.toString(), 0, refused.exitCode);
        assertEquals(
                refused.toString(),
                "{\"status\": \"WA_STATUS_DECODING_ERROR\", \"location\": \"\", \"random_call_count\": 0}",
                refused.stdout.trim());
    }

    private static String[] concat(String[] first, String[] second) {
        String[] both = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, both, first.length, second.length);
        return both;
    }

    /**
     * A run of a tool given nothing on its standard input, killed with its children (the JVM started by the {@code
     * .bat} script) when it lasts more than {@code seconds}: a failure, not a hanging test.
     */
    private Run runWithTimeout(long seconds, String tool, File workingDirectory, String... arguments)
            throws Exception {
        List<String> command = new ArrayList<>();
        command.add(new File(binDirectory, IS_WINDOWS ? tool + ".bat" : tool).getAbsolutePath());
        command.addAll(Arrays.asList(arguments));
        ProcessBuilder builder = new ProcessBuilder(command).directory(workingDirectory);
        builder.environment().put("JAVA_HOME", javaHome);
        builder.environment().remove("JAVA_OPTS");
        File stdoutFile = temporaryFolder.newFile();
        File stderrFile = temporaryFolder.newFile();
        builder.redirectOutput(stdoutFile);
        builder.redirectError(stderrFile);
        Process process = builder.start();
        process.getOutputStream().close();
        if (!process.waitFor(seconds, TimeUnit.SECONDS)) {
            process.descendants().forEach(ProcessHandle::destroyForcibly);
            process.destroyForcibly();
            process.waitFor();
            throw new AssertionError(tool + " " + String.join(" ", arguments) + ": still running after " + seconds + " s");
        }
        return new Run(process.exitValue(), Files.readAllBytes(stdoutFile.toPath()), Files.readAllBytes(stderrFile.toPath()));
    }

    /**
     * {@code --chunk-size} is an unsigned 64-bit value, any value at least the payload length giving a single chunk,
     * as {@code 0} does: from 2^63 to 2^64 - 1 too, which a signed comparison took for negative values.
     */
    @Test
    public void theDriverTakesChunkSizesOf2To63AndMoreAsASingleChunk() throws Exception {
        File directory = temporaryFolder.newFolder();
        writeDriverInputs(directory);
        List<byte[]> outputs = new ArrayList<>();
        for (String chunkSize : new String[] {"0", "9223372036854775808", "9223372036854775813", "18446744073709551615"}) {
            Run encrypted = runWithTimeout(
                    120, "wa_flightbox_test_driver", directory, "encrypt-cryptainer", "--profile", "profile.cbor",
                    "--input", "payload.bin", "--output-cryptainer", chunkSize + ".crypt.cbor", "--output-payload",
                    chunkSize + ".crypt.cbor.payload", "--format", "cbor", "--chunk-size", chunkSize, "--seed", "3");
            assertEquals(chunkSize, OFFLOADED_RANDOM_CALL_COUNT, randomCallCountOfSuccess(encrypted));
            outputs.add(Files.readAllBytes(directory.toPath().resolve(chunkSize + ".crypt.cbor")));
            outputs.add(Files.readAllBytes(directory.toPath().resolve(chunkSize + ".crypt.cbor.payload")));
        }
        for (int index = 2; index < outputs.size(); index++) {
            assertArrayEquals(String.valueOf(index), outputs.get(index % 2), outputs.get(index));
        }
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

    /**
     * With {@code --format flightbox --force} over a regular file, the temporary file has the permission bits of that
     * file from its creation on, while the recording is written, not only after the renaming, and the flightbox file
     * keeps them; exactly these bits, the umask narrowing none of them (0666). POSIX systems only.
     */
    @Test
    public void theFlightboxTemporaryFileHasThePermissionsOfTheReplacedFileWhileWritten() throws Exception {
        Assume.assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        for (String permissions : new String[] {"rw-------", "rw-rw-rw-"}) {
            File directory = temporaryFolder.newFolder();
            Files.write(directory.toPath().resolve("profile.cbor"), validProfile);
            Path finalFile = directory.toPath().resolve("out.flightbox");
            Path temporaryFile = directory.toPath().resolve("out.flightbox~");
            Files.write(finalFile, "previous recording".getBytes(StandardCharsets.UTF_8));
            Files.setPosixFilePermissions(finalFile, PosixFilePermissions.fromString(permissions));

            List<String> command = new ArrayList<>();
            command.add(new File(binDirectory, "wa_flightbox_encrypt_file_cli").getAbsolutePath());
            command.addAll(Arrays.asList("-", "-p", "profile.cbor", "--format", "flightbox", "-o", "out", "--force"));
            ProcessBuilder builder = new ProcessBuilder(command).directory(directory);
            builder.environment().put("JAVA_HOME", javaHome);
            builder.environment().remove("JAVA_OPTS");
            File stdoutFile = temporaryFolder.newFile();
            File stderrFile = temporaryFolder.newFile();
            builder.redirectOutput(stdoutFile);
            builder.redirectError(stderrFile);
            Process process = builder.start();
            // The input is a pipe kept open, so the tool writes and commits the label and the head of the temporary
            // file, then waits for the payload
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120);
            while (!(Files.exists(temporaryFile, LinkOption.NOFOLLOW_LINKS) && Files.size(temporaryFile) > 0)
                    && System.nanoTime() < deadline
                    && process.isAlive()) {
                Thread.sleep(10);
            }
            String temporaryPermissions = Files.exists(temporaryFile, LinkOption.NOFOLLOW_LINKS)
                    ? PosixFilePermissions.toString(
                            Files.getPosixFilePermissions(temporaryFile, LinkOption.NOFOLLOW_LINKS))
                    : "no temporary file";
            try (OutputStream stdin = process.getOutputStream()) {
                stdin.write("recording ".getBytes(StandardCharsets.UTF_8));
            } catch (IOException error) {
                // The tool has failed already, closing the pipe
            }
            int exitCode = process.waitFor();
            Run run = new Run(exitCode, Files.readAllBytes(stdoutFile.toPath()), Files.readAllBytes(stderrFile.toPath()));
            assertEquals(run.toString(), permissions, temporaryPermissions);
            assertEquals(run.toString(), 0, run.exitCode);
            assertEquals("out.flightbox", run.stdout.trim());
            assertEquals(
                    permissions,
                    PosixFilePermissions.toString(Files.getPosixFilePermissions(finalFile, LinkOption.NOFOLLOW_LINKS)));
            assertEquals(Arrays.asList("out.flightbox", "profile.cbor"), listFiles(directory));
        }
    }

    /**
     * With {@code --format flightbox --force}, a leftover temporary file with the read-only attribute (an unfinished
     * recording someone protected) is refused before anything is written, and kept (section 3.6 of the CLI
     * specification, "Flightbox files"). Windows only.
     */
    @Test
    public void theCliKeepsAReadOnlyLeftoverTemporaryFile() throws Exception {
        Assume.assumeTrue(IS_WINDOWS);
        File directory = temporaryFolder.newFolder();
        Files.write(directory.toPath().resolve("profile.cbor"), validProfile);
        Files.write(directory.toPath().resolve("input.bin"), "recording ".getBytes(StandardCharsets.UTF_8));
        Path leftover = directory.toPath().resolve("out.flightbox~");
        Files.write(leftover, "unfinished recording".getBytes(StandardCharsets.UTF_8));
        Files.setAttribute(leftover, "dos:readonly", true);
        Run run;
        try {
            run = run("wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "profile.cbor", "--format",
                    "flightbox", "-o", "out", "--force");
        } finally {
            Files.setAttribute(leftover, "dos:readonly", false);
        }
        assertEquals(run.toString(), 1, run.exitCode);
        assertEquals(run.toString(), "Error: cannot replace out.flightbox~ (read-only file)\n",
                run.stderr.replace("\r\n", "\n"));
        assertEquals(run.toString(), "", run.stdout);
        assertEquals("unfinished recording", new String(Files.readAllBytes(leftover), StandardCharsets.UTF_8));
        assertEquals(Arrays.asList("input.bin", "out.flightbox~", "profile.cbor"), listFiles(directory));
    }

    /**
     * On Windows, an output basename whose file name holds a colon, an NTFS alternate data stream ({@code ab:c}) or a
     * path relative to the current directory of a drive ({@code C:clip}), is refused before anything is read or
     * created (section 3.3, step 3, of the CLI specification).
     */
    @Test
    public void theCliRefusesColonsInTheFileNameOfTheOutputBasename() throws Exception {
        Assume.assumeTrue(IS_WINDOWS);
        File directory = temporaryFolder.newFolder();
        Files.write(directory.toPath().resolve("profile.cbor"), validProfile);
        Files.write(directory.toPath().resolve("input.bin"), "recording ".getBytes(StandardCharsets.UTF_8));
        String driveRelative = directory.toPath().toAbsolutePath().getRoot().toString().substring(0, 2) + "clip";
        for (String basename : new String[] {"ab:c", "ab:c.crypt", driveRelative}) {
            for (String format : new String[] {"json", "cbor", "flightbox"}) {
                Run run = run("wa_flightbox_encrypt_file_cli", directory, "input.bin", "-p", "profile.cbor",
                        "--format", format, "-o", basename);
                assertEquals(basename + " " + run, 1, run.exitCode);
                assertEquals(basename + " " + run, "Error: invalid output basename\n", run.stderr.replace("\r\n", "\n"));
                assertEquals(basename + " " + run, "", run.stdout);
                assertEquals(Arrays.asList("input.bin", "profile.cbor"), listFiles(directory));
            }
        }
    }

    // BATCH MODE //

    private static byte[] encodeRequests(List<String[]> commandLines) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        for (String[] commandLine : commandLines) {
            output.writeInt(commandLine.length);
            for (String argument : commandLine) {
                byte[] argumentBytes = argument.getBytes(StandardCharsets.UTF_8);
                output.writeInt(argumentBytes.length);
                output.write(argumentBytes);
            }
        }
        return bytes.toByteArray();
    }

    /** The responses of a batch: the exit code, stdout and stderr of each request. */
    private static List<Run> decodeResponses(byte[] responses) throws IOException {
        List<Run> runs = new ArrayList<>();
        DataInputStream input = new DataInputStream(new ByteArrayInputStream(responses));
        while (input.available() > 0) {
            int exitCode = input.readInt();
            byte[] stdout = new byte[input.readInt()];
            input.readFully(stdout);
            byte[] stderr = new byte[input.readInt()];
            input.readFully(stderr);
            runs.add(new Run(exitCode, stdout, stderr));
        }
        return runs;
    }

    private void writeDriverInputs(File directory) throws IOException {
        Files.write(directory.toPath().resolve("profile.cbor"), validProfile);
        Files.write(directory.toPath().resolve("truncated.cbor"), Arrays.copyOf(validProfile, 40));
        Files.write(
                directory.toPath().resolve("payload.bin"),
                "a recording ".repeat(2000).getBytes(StandardCharsets.UTF_8));
        Files.write(directory.toPath().resolve("metadata.cbor"), new byte[] {(byte) 0xa1, 0x61, 0x61, 0x01});
    }

    @Test
    public void theBatchModeGivesTheOutputsOfSingleRunsByteForByte() throws Exception {
        File batchDirectory = temporaryFolder.newFolder();
        File singleDirectory = temporaryFolder.newFolder();
        writeDriverInputs(batchDirectory);
        writeDriverInputs(singleDirectory);
        List<String[]> commandLines = Arrays.asList(
                new String[] {"build-info"},
                new String[] {"load-profile", "profile.cbor"},
                new String[] {"load-profile", "truncated.cbor"},
                new String[] {"load-profile", "missing.cbor"},
                new String[] {
                    "encrypt-cryptainer", "--profile", "profile.cbor", "--input", "payload.bin",
                    "--output-cryptainer", "inline.crypt.json", "--format", "json", "--seed", "7", "--time", "123"
                },
                new String[] {
                    "encrypt-cryptainer", "--profile", "profile.cbor", "--input", "payload.bin",
                    "--output-cryptainer", "offloaded.crypt.cbor", "--output-payload", "offloaded.crypt.cbor.payload",
                    "--format", "cbor", "--metadata", "metadata.cbor", "--chunk-size", "1000"
                },
                new String[] {
                    "encrypt-cryptainer", "--profile", "truncated.cbor", "--input", "payload.bin",
                    "--output-cryptainer", "refused.crypt.cbor"
                },
                new String[] {"encrypt-cryptainer", "--profile", "profile.cbor", "--seed", "x"},
                new String[] {"cbor-decode", "a0"},
                new String[] {"batch"},
                new String[] {});

        Run batch = runWithInput("wa_flightbox_test_driver", batchDirectory, encodeRequests(commandLines), "batch");
        assertEquals(batch.toString(), 0, batch.exitCode);
        assertEquals("", batch.stderr);
        List<Run> responses = decodeResponses(batch.stdoutBytes);
        assertEquals(commandLines.size(), responses.size());
        for (int index = 0; index < commandLines.size(); index++) {
            // A request "batch" is a usage error, a single run of "batch" being the batch mode, given no request
            String[] singleCommandLine =
                    Arrays.equals(commandLines.get(index), new String[] {"batch"})
                            ? new String[] {"batch", "nested"}
                            : commandLines.get(index);
            Run single = run("wa_flightbox_test_driver", singleDirectory, singleCommandLine);
            String name = Arrays.toString(commandLines.get(index));
            assertEquals(name, single.exitCode, responses.get(index).exitCode);
            assertArrayEquals(name, single.stdoutBytes, responses.get(index).stdoutBytes);
            assertEquals(name, single.stderr, responses.get(index).stderr);
        }
        assertEquals(OFFLOADED_RANDOM_CALL_COUNT, randomCallCountOfSuccess(responses.get(5)));
        assertEquals(2, responses.get(9).exitCode);
        assertEquals(listFiles(singleDirectory), listFiles(batchDirectory));
        assertTrue(listFiles(batchDirectory).contains("offloaded.crypt.cbor.payload"));
        for (String name : listFiles(singleDirectory)) {
            assertArrayEquals(
                    name,
                    Files.readAllBytes(singleDirectory.toPath().resolve(name)),
                    Files.readAllBytes(batchDirectory.toPath().resolve(name)));
        }
    }

    @Test
    public void theBatchModeTakesArgumentsOutsideTheAnsiCodePage() throws Exception {
        File directory = temporaryFolder.newFolder();
        Path profile;
        try {
            profile = directory.toPath().resolve("profil é日本 Ж.cbor");
            Files.write(profile, validProfile);
        } catch (InvalidPathException | IOException error) {
            return; // A file system without such names
        }
        byte[] requests = encodeRequests(Arrays.<String[]>asList(new String[] {"load-profile", profile.toString()}));
        Run batch = runWithInput("wa_flightbox_test_driver", directory, requests, "batch");
        assertEquals(batch.toString(), 0, batch.exitCode);
        List<Run> responses = decodeResponses(batch.stdoutBytes);
        assertEquals(1, responses.size());
        assertEquals("{\"status\": \"WA_STATUS_OK\", \"location\": \"\"}", responses.get(0).stdout.trim());
    }
}
