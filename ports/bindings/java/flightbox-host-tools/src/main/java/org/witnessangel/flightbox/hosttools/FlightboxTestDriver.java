// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.witnessangel.flightbox.BuildInformation;
import org.witnessangel.flightbox.CryptainerEncryptor;
import org.witnessangel.flightbox.CryptainerMetadata;
import org.witnessangel.flightbox.DeviceProfile;
import org.witnessangel.flightbox.DocumentFormat;
import org.witnessangel.flightbox.EncryptorOptions;
import org.witnessangel.flightbox.FlightboxException;
import org.witnessangel.flightbox.FlightboxFileOutput;
import org.witnessangel.flightbox.FlightboxLibrary;
import org.witnessangel.flightbox.FlightboxStatus;
import org.witnessangel.flightbox.FlightboxTestSupport;

/**
 * Test driver of the pytest interoperability tests ({@code ports/reimplementations/c-language/tests/interop}), with the
 * command-line protocol of the C and Rust drivers of the same name for the subcommands that a binding can offer
 * (design D16): each prints one JSON object on stdout, with {@code status} holding the status name.
 *
 * <pre>
 * build-info                    the build information of the wrapper (implementation "java", version,
 *                               native_library_version, backend, document_formats, test_support), subcommands
 * load-profile PROFILE_FILE     profile loading status and error location
 * encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE [--output-payload FILE]
 *                    [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
 *                               deterministic cryptainer (seeded random, clock T in 1/10000 s incremented per call);
 *                               offloaded when --output-payload is given; N = 0 for one chunk; prints status,
 *                               location and random_call_count
 * encrypt-cryptainer --profile FILE --input FILE --output-flightbox FILE
 *                    [--format cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
 *                               the same, into a flightbox file written directly, without a temporary name nor
 *                               commits
 * batch                         the command lines of many runs on stdin, their exit codes and outputs on stdout
 *                               ({@link TestDriverBatch}); a request may not be "batch" itself
 * </pre>
 *
 * <p>The primitive subcommands of the C and Rust drivers ({@code symmetric-encrypt}, {@code hpke-seal}, {@code
 * ml-kem-encapsulate}, {@code cbor-decode}, {@code serialize}, {@code wrap-key}) run functions that the bindings do
 * not export: {@code build-info} lists the subcommands offered, and the suite skips the tests needing the others.
 * Like the C, Rust and Go drivers, {@code encrypt-cryptainer} reports {@code random_call_count}, the number of calls to
 * the deterministic random generator, which the native test support counts at creation ({@link
 * FlightboxTestSupport#randomCallCount}), the creation making every draw; it is 0 when no encryptor was created (a
 * profile, metadata or creation failure, all before any draw with this generator but those of the crypto backend). Exit
 * code: 0 when the subcommand ran (whatever its status), 2 on usage errors, 1 on driver failures.
 */
public final class FlightboxTestDriver {
    /** The subcommands of this driver, as {@code build-info} lists them. */
    static final List<String> SUBCOMMANDS =
            Arrays.asList("build-info", "load-profile", "encrypt-cryptainer", TestDriverBatch.SUBCOMMAND);

    private static final String STATUS_OK = "WA_STATUS_OK";


    private final PrintStream stdout;
    private final PrintStream stderr;
    /** Whether this run is a request of the batch mode, whose standard input carries the requests. */
    private final boolean inBatch;

    /**
     * A run of the driver.
     *
     * @param stdout where its JSON object goes
     * @param stderr where its messages go
     * @param inBatch whether it is a request of the batch mode
     */
    FlightboxTestDriver(PrintStream stdout, PrintStream stderr, boolean inBatch) {
        this.stdout = stdout;
        this.stderr = stderr;
        this.inBatch = inBatch;
    }

    /** How a subcommand ended without printing its JSON object. */
    private static final class DriverException extends Exception {
        private static final long serialVersionUID = 1L;

        final int exitCode;

        DriverException(int exitCode) {
            super(null, null, false, false);
            this.exitCode = exitCode;
        }
    }

    private DriverException usageError(String message) {
        stderr.println("Error: " + message);
        return new DriverException(HostTools.EXIT_USAGE_ERROR);
    }

    private DriverException usageError() {
        return new DriverException(HostTools.EXIT_USAGE_ERROR);
    }

    private DriverException failure(String message) {
        stderr.println("Error: " + message);
        return new DriverException(HostTools.EXIT_FAILURE);
    }

    /** The JSON object printed by a subcommand, with the separators of Python's {@code json.dumps()}. */
    static final class JsonOutput {
        private final StringBuilder text = new StringBuilder();

        private void beginField(String name) {
            text.append(text.length() == 0 ? "{" : ", ");
            appendString(text, name);
            text.append(": ");
        }

        JsonOutput textField(String name, String value) {
            beginField(name);
            appendString(text, value);
            return this;
        }

        /** A field holding a count, an unsigned 64-bit value. */
        JsonOutput integerField(String name, long value) {
            beginField(name);
            text.append(Long.toUnsignedString(value));
            return this;
        }

        JsonOutput booleanField(String name, boolean value) {
            beginField(name);
            text.append(value);
            return this;
        }

        JsonOutput textListField(String name, List<String> values) {
            beginField(name);
            text.append('[');
            for (int index = 0; index < values.size(); index++) {
                if (index > 0) {
                    text.append(", ");
                }
                appendString(text, values.get(index));
            }
            text.append(']');
            return this;
        }

        static void appendString(StringBuilder output, String value) {
            output.append('"');
            for (int index = 0; index < value.length(); index++) {
                char character = value.charAt(index);
                if (character == '"' || character == '\\') {
                    output.append('\\').append(character);
                } else if (character < 0x20) {
                    output.append(String.format("\\u%04x", (int) character));
                } else {
                    output.append(character);
                }
            }
            output.append('"');
        }

        @Override
        public String toString() {
            return text.length() == 0 ? "{}" : text + "}";
        }
    }

    // SUBCOMMANDS //

    private JsonOutput buildInfo(List<String> arguments) throws DriverException {
        if (!arguments.isEmpty()) {
            throw usageError();
        }
        // The build information of the wrapper (capability flightbox-encryptor-api), then the driver's own fields
        BuildInformation information = FlightboxLibrary.getBuildInformation();
        if (!information.isTestSupport()) {
            throw failure("the native library is not a test-support build: " + information);
        }
        List<String> formatNames = new ArrayList<>();
        for (DocumentFormat format : information.getDocumentFormats()) {
            formatNames.add(HostTools.documentFormatName(format));
        }
        return new JsonOutput()
                .textField("implementation", information.getImplementation())
                .textField("version", information.getVersion())
                .textField("native_library_version", information.getNativeLibraryVersion())
                .textField("backend", information.getBackend())
                .textListField("document_formats", formatNames)
                .booleanField("test_support", information.isTestSupport())
                .textListField("subcommands", SUBCOMMANDS)
                .textField("status", STATUS_OK);
    }

    private JsonOutput loadProfile(List<String> arguments) throws DriverException {
        if (arguments.size() != 1) {
            throw usageError();
        }
        String profilePath = arguments.get(0);
        byte[] profileBytes;
        try {
            profileBytes = readInput(profilePath);
        } catch (IOException error) {
            throw failure("cannot read " + profilePath);
        }
        String status = STATUS_OK;
        String location = "";
        try {
            DeviceProfile.load(profileBytes).close();
        } catch (FlightboxException error) {
            status = error.getStatusName();
            location = error.getErrorLocation();
        }
        return new JsonOutput().textField("status", status).textField("location", location);
    }

    /** The arguments of {@code encrypt-cryptainer}. */
    private static final class EncryptionArguments {
        @Nullable String profilePath;
        @Nullable String inputPath;
        @Nullable String cryptainerPath;
        @Nullable String payloadPath;
        /** {@code --output-flightbox}, which excludes the two outputs above. */
        @Nullable String flightboxPath;
        @Nullable String metadataPath;
        DocumentFormat documentFormat = EncryptorOptions.defaults().getDocumentFormat();
        /** Whether {@code --format} was given, rather than the build default taken. */
        boolean isFormatGiven;
        /** 0: one chunk */
        long chunkSize;
        long seed = 1;
        long time = FlightboxTestSupport.DEFAULT_START_TIME;
    }

    private long parseUnsignedArgument(String name, String text) throws DriverException {
        Long value = HostTools.parseUnsigned(text);
        if (value == null) {
            throw usageError("invalid " + name + " " + text);
        }
        return value;
    }

    private EncryptionArguments parseEncryptionArguments(List<String> arguments) throws DriverException {
        EncryptionArguments parsed = new EncryptionArguments();
        for (int index = 0; index + 1 < arguments.size(); index += 2) {
            String name = arguments.get(index);
            String value = arguments.get(index + 1);
            switch (name) {
                case "--profile":
                    parsed.profilePath = value;
                    break;
                case "--input":
                    parsed.inputPath = value;
                    break;
                case "--output-cryptainer":
                    parsed.cryptainerPath = value;
                    break;
                case "--output-payload":
                    parsed.payloadPath = value;
                    break;
                case "--output-flightbox":
                    parsed.flightboxPath = value;
                    break;
                case "--metadata":
                    parsed.metadataPath = value;
                    break;
                case "--format":
                    DocumentFormat format = HostTools.parseDocumentFormat(value);
                    if (format == null) {
                        throw usageError("unknown format " + value + " (json or cbor)");
                    }
                    parsed.documentFormat = format;
                    parsed.isFormatGiven = true;
                    break;
                case "--chunk-size":
                    parsed.chunkSize = parseUnsignedArgument("chunk size", value);
                    break;
                case "--seed":
                    parsed.seed = parseUnsignedArgument("seed", value);
                    break;
                case "--time":
                    parsed.time = parseUnsignedArgument("time", value);
                    break;
                default:
                    throw usageError("unknown option " + name);
            }
        }
        String requiredOptionsMessage =
                "--profile, --input, and --output-cryptainer or --output-flightbox are required, options taking a value";
        if (parsed.flightboxPath != null) {
            if (parsed.cryptainerPath != null || parsed.payloadPath != null) {
                throw usageError("--output-flightbox excludes --output-cryptainer and --output-payload");
            }
            // The documents of a flightbox file are WA-CBOR (section 4.5 of the command-line specification)
            if (parsed.isFormatGiven && parsed.documentFormat != DocumentFormat.CBOR) {
                throw usageError("--output-flightbox takes the cbor format only");
            }
        } else if (parsed.cryptainerPath == null) {
            throw usageError(requiredOptionsMessage);
        }
        if (arguments.size() % 2 != 0 || parsed.profilePath == null || parsed.inputPath == null) {
            throw usageError(requiredOptionsMessage);
        }
        return parsed;
    }

    /** The outputs of a deterministic encryption. */
    private static final class EncryptionOutputs {
        final byte[] cryptainer;
        final byte @Nullable [] payloadCiphertext;

        EncryptionOutputs(byte[] cryptainer, byte @Nullable [] payloadCiphertext) {
            this.cryptainer = cryptainer;
            this.payloadCiphertext = payloadCiphertext;
        }
    }

    /**
     * The number of calls to the random generator of an encryption, read from its encryptor once created: 0 until
     * then, so 0 when the creation fails.
     */
    private static final class RandomCalls {
        long count;
    }

    /** The destination of a flightbox file in memory, whose commits do nothing: the file is written afterwards. */
    private static final class InMemoryFlightboxFileOutput implements FlightboxFileOutput {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        @Override
        public void write(byte[] written) {
            bytes.write(written, 0, written.length);
        }

        @Override
        public void commit() {
            // Nothing to commit: the file is written directly once finished, without a temporary name
        }
    }

    /**
     * Steps 2 and 3: the chunks of the payload, or one empty chunk if there is none, then the document. {@code
     * chunkSizeArgument} holds an unsigned 64-bit value, compared as such: 0, or any value at least the payload length
     * (2^63 to 2^64 - 1 included), gives a single chunk.
     */
    private static byte[] encryptChunks(CryptainerEncryptor encryptor, byte[] payload, long chunkSizeArgument)
            throws FlightboxException, IOException {
        int chunkSize = chunkSizeArgument != 0 && Long.compareUnsigned(chunkSizeArgument, payload.length) <= 0
                ? (int) chunkSizeArgument
                : Math.max(payload.length, 1);
        int offset = 0;
        do {
            int length = Math.min(chunkSize, payload.length - offset);
            encryptor.encryptChunk(payload, offset, length);
            offset += length;
        } while (offset < payload.length);
        return encryptor.finalizeCryptainer().toByteArray();
    }

    private static EncryptionOutputs encryptDeterministically(
            EncryptionArguments arguments,
            byte[] profileBytes,
            byte @Nullable [] metadataBytes,
            byte[] payload,
            RandomCalls randomCalls)
            throws FlightboxException, IOException {
        try (DeviceProfile profile = DeviceProfile.load(profileBytes)) {
            CryptainerMetadata metadata = metadataBytes == null ? null : CryptainerMetadata.fromWaCbor(metadataBytes);
            EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(arguments.documentFormat);
            if (arguments.flightboxPath != null) {
                // The draws of an offloaded run in WA-CBOR: the cryptainer is the tail, kept for no output
                InMemoryFlightboxFileOutput file = new InMemoryFlightboxFileOutput();
                try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicFlightboxFile(
                        profile, metadata, options, file, arguments.seed, arguments.time)) {
                    randomCalls.count = FlightboxTestSupport.randomCallCount(encryptor);
                    encryptChunks(encryptor, payload, arguments.chunkSize);
                    return new EncryptionOutputs(file.bytes.toByteArray(), null);
                }
            }
            if (arguments.payloadPath != null) {
                ByteArrayOutputStream payloadCiphertext = new ByteArrayOutputStream();
                try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicOffloaded(
                        profile, metadata, options, payloadCiphertext, arguments.seed, arguments.time)) {
                    randomCalls.count = FlightboxTestSupport.randomCallCount(encryptor);
                    byte[] cryptainer = encryptChunks(encryptor, payload, arguments.chunkSize);
                    return new EncryptionOutputs(cryptainer, payloadCiphertext.toByteArray());
                }
            }
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicInline(
                    profile, metadata, options, arguments.seed, arguments.time)) {
                randomCalls.count = FlightboxTestSupport.randomCallCount(encryptor);
                return new EncryptionOutputs(encryptChunks(encryptor, payload, arguments.chunkSize), null);
            }
        }
    }

    /** The whole content of a file, or of the standard input for {@code -} outside the batch mode. */
    private byte[] readInput(String path) throws IOException {
        if (inBatch && path.equals("-")) {
            throw new IOException("the standard input carries the batch requests");
        }
        return HostTools.readFile(path);
    }

    private static void writeFile(String path, byte[] bytes) throws IOException {
        try (OutputStream output = Files.newOutputStream(HostTools.toPath(path))) {
            output.write(bytes);
        }
    }

    private JsonOutput encryptCryptainer(List<String> arguments) throws DriverException {
        EncryptionArguments parsed = parseEncryptionArguments(arguments);
        byte[] profileBytes;
        byte[] payload;
        byte[] metadataBytes;
        try {
            profileBytes = readInput(parsed.profilePath);
            payload = readInput(parsed.inputPath);
            metadataBytes = parsed.metadataPath == null ? null : readInput(parsed.metadataPath);
        } catch (IOException | OutOfMemoryError error) {
            throw failure("cannot read an input file, or out of memory");
        }
        String status = STATUS_OK;
        String location = "";
        RandomCalls randomCalls = new RandomCalls();
        try {
            EncryptionOutputs outputs =
                    encryptDeterministically(parsed, profileBytes, metadataBytes, payload, randomCalls);
            try {
                if (parsed.payloadPath != null && outputs.payloadCiphertext != null) {
                    writeFile(parsed.payloadPath, outputs.payloadCiphertext);
                }
                // The flightbox file, or the cryptainer file: one of the two paths is given
                String outputPath = parsed.flightboxPath != null ? parsed.flightboxPath : parsed.cryptainerPath;
                if (outputPath == null) {
                    throw failure("no output path");
                }
                writeFile(outputPath, outputs.cryptainer);
            } catch (IOException error) {
                throw failure("cannot write the output files");
            }
        } catch (FlightboxException error) {
            status = error.getStatusName();
            location = error.getErrorLocation();
        } catch (IOException error) {
            // The payload ciphertext goes to memory: no stream can fail
            status = FlightboxStatus.SINK_WRITE_FAILURE.getStatusName();
        }
        return new JsonOutput()
                .textField("status", status)
                .textField("location", location)
                .integerField("random_call_count", randomCalls.count);
    }

    private void printUsage() {
        stderr.print(
                "Usage: wa_flightbox_test_driver SUBCOMMAND ARGUMENTS...\n"
                        + "  build-info\n"
                        + "  load-profile PROFILE_FILE\n"
                        + "  encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE"
                        + " [--output-payload FILE]\n"
                        + "                     [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N]"
                        + " [--time T]\n"
                        + "  encrypt-cryptainer --profile FILE --input FILE --output-flightbox FILE\n"
                        + "                     [--format cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]\n"
                        + "  batch  (the requests on stdin, the responses on stdout)\n"
                        + "(the primitive subcommands of the C and Rust drivers are not offered by the Java bindings)\n");
        stderr.flush();
    }

    /**
     * Run one subcommand: its JSON object on the standard output of this run, its messages on its standard error.
     *
     * @param commandLine the subcommand and its arguments
     * @return the exit code
     */
    int run(List<String> commandLine) {
        try {
            if (commandLine.isEmpty()) {
                throw usageError();
            }
            List<String> arguments = commandLine.subList(1, commandLine.size());
            JsonOutput output;
            switch (commandLine.get(0)) {
                case "build-info":
                    output = buildInfo(arguments);
                    break;
                case "load-profile":
                    output = loadProfile(arguments);
                    break;
                case "encrypt-cryptainer":
                    output = encryptCryptainer(arguments);
                    break;
                default:
                    // "batch" alone is run by main(), not by a run of the driver nor by a request of the batch mode
                    throw usageError();
            }
            stdout.print(output + "\n");
            stdout.flush();
            return stdout.checkError() ? HostTools.EXIT_FAILURE : HostTools.EXIT_SUCCESS;
        } catch (DriverException error) {
            if (error.exitCode == HostTools.EXIT_USAGE_ERROR) {
                printUsage();
            }
            return error.exitCode;
        }
    }

    /**
     * Run the driver, or its batch mode for the command line {@code batch}.
     *
     * @param commandLine the subcommand and its arguments
     */
    public static void main(String[] commandLine) {
        HostTools.useInstalledNativeLibrary();
        int exitCode;
        if (commandLine.length == 1 && commandLine[0].equals(TestDriverBatch.SUBCOMMAND)) {
            exitCode = TestDriverBatch.serve(
                    new FileInputStream(FileDescriptor.in),
                    new FileOutputStream(FileDescriptor.out),
                    HostTools.STDERR,
                    (request, requestStdout, requestStderr) ->
                            new FlightboxTestDriver(requestStdout, requestStderr, true).run(request));
        } else {
            exitCode = new FlightboxTestDriver(HostTools.STDOUT, HostTools.STDERR, false).run(Arrays.asList(commandLine));
        }
        System.exit(exitCode);
    }
}
