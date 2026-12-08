// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;
import org.witnessangel.flightbox.CryptainerEncryptor;
import org.witnessangel.flightbox.CryptainerMetadata;
import org.witnessangel.flightbox.DeviceProfile;
import org.witnessangel.flightbox.DocumentFormat;
import org.witnessangel.flightbox.EncryptorOptions;
import org.witnessangel.flightbox.FlightboxException;
import org.witnessangel.flightbox.FlightboxStatus;
import org.witnessangel.flightbox.FlightboxTestSupport;

/**
 * Test driver of the pytest interoperability tests ({@code reimplementations/c-language/tests/interop}), with the
 * command-line protocol of the C and Rust drivers of the same name for the subcommands that a binding can offer
 * (design D16): each prints one JSON object on stdout, with {@code status} holding the status name.
 *
 * <pre>
 * build-info                    implementation "java", crypto backend, document formats, subcommands
 * load-profile PROFILE_FILE     profile loading status and error location
 * encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE [--output-payload FILE]
 *                    [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
 *                               deterministic cryptainer (seeded random, clock T in 1/10000 s incremented per call);
 *                               offloaded when --output-payload is given; N = 0 for one chunk
 * </pre>
 *
 * <p>The primitive subcommands of the C and Rust drivers ({@code symmetric-encrypt}, {@code hpke-seal}, {@code
 * ml-kem-encapsulate}, {@code cbor-decode}, {@code serialize}, {@code wrap-key}) run functions that the bindings do
 * not export: {@code build-info} lists the subcommands offered, and the suite skips the tests needing the others.
 * Unlike the Rust driver, {@code encrypt-cryptainer} does not report {@code random_call_count}, which the native
 * library does not expose. Exit code: 0 when the subcommand ran (whatever its status), 2 on usage errors, 1 on driver
 * failures.
 */
public final class FlightboxTestDriver {
    /** The subcommands of this driver, as {@code build-info} lists them. */
    static final List<String> SUBCOMMANDS = Arrays.asList("build-info", "load-profile", "encrypt-cryptainer");

    private static final String STATUS_OK = "WA_STATUS_OK";

    private static final Pattern BACKEND_PATTERN = Pattern.compile("\"backend\"\\s*:\\s*\"([A-Z0-9_]+)\"");
    private static final Pattern DOCUMENT_FORMATS_PATTERN =
            Pattern.compile("\"document_formats\"\\s*:\\s*\\[([^\\]]*)\\]");

    private FlightboxTestDriver() {}

    /** How a subcommand ended without printing its JSON object. */
    private static final class DriverException extends Exception {
        private static final long serialVersionUID = 1L;

        final int exitCode;

        DriverException(int exitCode) {
            super(null, null, false, false);
            this.exitCode = exitCode;
        }
    }

    private static DriverException usageError(String message) {
        HostTools.STDERR.println("Error: " + message);
        return new DriverException(HostTools.EXIT_USAGE_ERROR);
    }

    private static DriverException usageError() {
        return new DriverException(HostTools.EXIT_USAGE_ERROR);
    }

    private static DriverException failure(String message) {
        HostTools.STDERR.println("Error: " + message);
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

    private static JsonOutput buildInfo(List<String> arguments) throws DriverException {
        if (!arguments.isEmpty()) {
            throw usageError();
        }
        String information = FlightboxTestSupport.buildInformation();
        if (!FlightboxTestSupport.isTestSupportBuild()) {
            throw failure("the native library is not a test-support build: " + information);
        }
        Matcher backend = BACKEND_PATTERN.matcher(information);
        Matcher documentFormats = DOCUMENT_FORMATS_PATTERN.matcher(information);
        if (!backend.find() || !documentFormats.find()) {
            throw failure("unexpected build information of the native library: " + information);
        }
        List<String> formatNames = Arrays.asList(documentFormats.group(1).replace("\"", "").split("\\s*,\\s*"));
        return new JsonOutput()
                .textField("implementation", "java")
                .textField("backend", backend.group(1))
                .textListField("document_formats", formatNames)
                .textListField("subcommands", SUBCOMMANDS)
                .textField("status", STATUS_OK);
    }

    private static JsonOutput loadProfile(List<String> arguments) throws DriverException {
        if (arguments.size() != 1) {
            throw usageError();
        }
        String profilePath = arguments.get(0);
        byte[] profileBytes;
        try {
            profileBytes = HostTools.readFile(profilePath);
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
        @Nullable String metadataPath;
        DocumentFormat documentFormat = EncryptorOptions.defaults().getDocumentFormat();
        /** 0: one chunk */
        long chunkSize;
        long seed = 1;
        long time = FlightboxTestSupport.DEFAULT_START_TIME;
    }

    private static long parseUnsignedArgument(String name, String text) throws DriverException {
        Long value = HostTools.parseUnsigned(text);
        if (value == null) {
            throw usageError("invalid " + name + " " + text);
        }
        return value;
    }

    private static EncryptionArguments parseEncryptionArguments(List<String> arguments) throws DriverException {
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
                case "--metadata":
                    parsed.metadataPath = value;
                    break;
                case "--format":
                    DocumentFormat format = HostTools.parseDocumentFormat(value);
                    if (format == null) {
                        throw usageError("unknown format " + value + " (json or cbor)");
                    }
                    parsed.documentFormat = format;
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
        if (arguments.size() % 2 != 0
                || parsed.profilePath == null
                || parsed.inputPath == null
                || parsed.cryptainerPath == null) {
            throw usageError("--profile, --input and --output-cryptainer are required, options taking a value");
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

    /** Steps 2 and 3: the chunks of the payload, or one empty chunk if there is none, then the document. */
    private static byte[] encryptChunks(CryptainerEncryptor encryptor, byte[] payload, long chunkSizeArgument)
            throws FlightboxException, IOException {
        int chunkSize = chunkSizeArgument != 0 && chunkSizeArgument <= payload.length
                ? (int) chunkSizeArgument
                : Math.max(payload.length, 1);
        int offset = 0;
        do {
            int length = Math.min(chunkSize, payload.length - offset);
            encryptor.encryptChunk(payload, offset, length);
            offset += length;
        } while (offset < payload.length);
        return encryptor.finish().toByteArray();
    }

    private static EncryptionOutputs encryptDeterministically(
            EncryptionArguments arguments, byte[] profileBytes, byte @Nullable [] metadataBytes, byte[] payload)
            throws FlightboxException, IOException {
        try (DeviceProfile profile = DeviceProfile.load(profileBytes)) {
            CryptainerMetadata metadata = metadataBytes == null ? null : CryptainerMetadata.fromWaCbor(metadataBytes);
            EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(arguments.documentFormat);
            if (arguments.payloadPath != null) {
                ByteArrayOutputStream payloadCiphertext = new ByteArrayOutputStream();
                try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicOffloaded(
                        profile, metadata, options, payloadCiphertext, arguments.seed, arguments.time)) {
                    byte[] cryptainer = encryptChunks(encryptor, payload, arguments.chunkSize);
                    return new EncryptionOutputs(cryptainer, payloadCiphertext.toByteArray());
                }
            }
            try (CryptainerEncryptor encryptor = FlightboxTestSupport.createDeterministicInline(
                    profile, metadata, options, arguments.seed, arguments.time)) {
                return new EncryptionOutputs(encryptChunks(encryptor, payload, arguments.chunkSize), null);
            }
        }
    }

    private static void writeFile(String path, byte[] bytes) throws IOException {
        try (OutputStream output = Files.newOutputStream(HostTools.toPath(path))) {
            output.write(bytes);
        }
    }

    private static JsonOutput encryptCryptainer(List<String> arguments) throws DriverException {
        EncryptionArguments parsed = parseEncryptionArguments(arguments);
        byte[] profileBytes;
        byte[] payload;
        byte[] metadataBytes;
        try {
            profileBytes = HostTools.readFile(parsed.profilePath);
            payload = HostTools.readFile(parsed.inputPath);
            metadataBytes = parsed.metadataPath == null ? null : HostTools.readFile(parsed.metadataPath);
        } catch (IOException | OutOfMemoryError error) {
            throw failure("cannot read an input file, or out of memory");
        }
        String status = STATUS_OK;
        String location = "";
        try {
            EncryptionOutputs outputs = encryptDeterministically(parsed, profileBytes, metadataBytes, payload);
            try {
                if (parsed.payloadPath != null && outputs.payloadCiphertext != null) {
                    writeFile(parsed.payloadPath, outputs.payloadCiphertext);
                }
                writeFile(parsed.cryptainerPath, outputs.cryptainer);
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
        return new JsonOutput().textField("status", status).textField("location", location);
    }

    private static void printUsage() {
        HostTools.STDERR.print(
                "Usage: wa_flightbox_test_driver SUBCOMMAND ARGUMENTS...\n"
                        + "  build-info\n"
                        + "  load-profile PROFILE_FILE\n"
                        + "  encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE"
                        + " [--output-payload FILE]\n"
                        + "                     [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N]"
                        + " [--time T]\n"
                        + "(the primitive subcommands of the C and Rust drivers are not offered by the Java bindings)\n");
        HostTools.STDERR.flush();
    }

    /**
     * Run the driver.
     *
     * @param commandLine the subcommand and its arguments
     */
    public static void main(String[] commandLine) {
        HostTools.useInstalledNativeLibrary();
        int exitCode;
        try {
            if (commandLine.length == 0) {
                throw usageError();
            }
            List<String> arguments = Arrays.asList(commandLine).subList(1, commandLine.length);
            JsonOutput output;
            switch (commandLine[0]) {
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
                    throw usageError();
            }
            HostTools.STDOUT.print(output + "\n");
            HostTools.STDOUT.flush();
            exitCode = HostTools.STDOUT.checkError() ? HostTools.EXIT_FAILURE : HostTools.EXIT_SUCCESS;
        } catch (DriverException error) {
            if (error.exitCode == HostTools.EXIT_USAGE_ERROR) {
                printUsage();
            }
            exitCode = error.exitCode;
        }
        System.exit(exitCode);
    }
}
