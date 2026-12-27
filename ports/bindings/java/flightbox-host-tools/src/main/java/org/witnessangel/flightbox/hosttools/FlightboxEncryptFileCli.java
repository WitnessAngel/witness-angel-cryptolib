// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.witnessangel.flightbox.CryptainerEncryptor;
import org.witnessangel.flightbox.CryptainerMetadata;
import org.witnessangel.flightbox.DeviceProfile;
import org.witnessangel.flightbox.DocumentFormat;
import org.witnessangel.flightbox.EncryptorOptions;
import org.witnessangel.flightbox.FinishedCryptainer;
import org.witnessangel.flightbox.FlightboxException;
import org.witnessangel.flightbox.FlightboxFileOutput;
import org.witnessangel.flightbox.FlightboxStatus;
import org.witnessangel.flightbox.FlightboxTestSupport;

/**
 * Host command-line tool: encrypt a file into a cryptainer with a device profile, with the arguments, messages, exit
 * statuses and file rules of the C and Rust tools of the same name
 * ({@code ports/reimplementations/rust/wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs}), over the
 * Java wrapper and the operating system's randomness.
 *
 * <p>The payload ciphertext is offloaded into {@code <cryptainer file>.payload} unless {@code --bundle} is given; the
 * payload file is written first and the cryptainer last, so that a cryptainer never refers to a missing payload, and
 * the files created are deleted on failure; none is created before the profile, the metadata and the options are
 * validated. With {@code --force}, existing output files are only replaced (by renaming) once their new versions are
 * complete and written to the storage device, and together: when one of them cannot be replaced, the other one is
 * put back. A cryptainer file and the payload file named after it go together: {@code --bundle} refuses an existing
 * payload file too, and removes it with {@code --force}. Output files that are one of the input files are always
 * refused.
 *
 * <p>With {@code --format flightbox}, the output is a flightbox file ({@code
 * docs/specifications/flightbox_file_format.md}), which the library writes as it encrypts, into {@code <flightbox
 * file>~}: created by the first write of the library, flushed to the storage device at each commit it asks for, and
 * renamed to the flightbox file once finished (section 3 of {@code
 * docs/flightbox_specifications/flightbox_cli_specification.md}). Without {@code --force}, the renaming never
 * replaces a file: it is a hard link followed by the deletion of the temporary name, or, where hard links fail, a
 * check that nothing exists followed by a renaming, as in the Rust tool.
 */
public final class FlightboxEncryptFileCli {
    static final int DEFAULT_CHUNK_SIZE = 1024 * 1024;
    static final long MAXIMUM_CHUNK_SIZE = 1024L * 1024 * 1024;

    private FlightboxEncryptFileCli() {}

    /** The parsed command line. */
    static final class CliArguments {
        String inputPath = "";
        String profilePath = "";
        @Nullable String metadataPath;
        /** Null: the input path. */
        @Nullable String outputBasename;
        DocumentFormat documentFormat = EncryptorOptions.defaults().getDocumentFormat();
        /** {@code --format flightbox}, the document format being then WA-CBOR. */
        boolean isFlightboxFile;
        boolean isBundle;
        boolean isForced;
        int chunkSize = DEFAULT_CHUNK_SIZE;
    }

    /** A command line that does not lead to an encryption. */
    static final class CommandLineException extends Exception {
        private static final long serialVersionUID = 1L;

        /** Whether help was asked, rather than a usage error made. */
        final boolean isHelp;

        CommandLineException(boolean isHelp) {
            super(null, null, false, false);
            this.isHelp = isHelp;
        }
    }

    static String usage() {
        return "Usage: wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE\n"
                + "\n"
                + "Encrypt INPUT_FILE (or '-' for stdin) into a cryptainer, with a WA-CBOR device profile.\n"
                + "\n"
                + "Options:\n"
                + "  -p, --profile FILE          device profile (WA-CBOR), required\n"
                + "  -o, --output-basename NAME  basename of the output files (default: INPUT_FILE); a trailing\n"
                + "                              .crypt, .crypt.json, .crypt.cbor or .flightbox suffix, in any case, is\n"
                + "                              stripped\n"
                + "  -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)\n"
                + "  --format json|cbor|flightbox\n"
                + "                              cryptainer format, also used for its key ciphertexts (default: json);\n"
                + "                              flightbox writes a single <basename>.flightbox file, in WA-CBOR, through\n"
                + "                              <basename>.flightbox~, which must not exist either\n"
                + "  --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded\n"
                + "                              into <cryptainer file>.payload, which must not exist then either); no\n"
                + "                              effect with --format flightbox\n"
                + "  --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: "
                + DEFAULT_CHUNK_SIZE + ")\n"
                + "  --force                     replace existing output files, once the new ones are complete (with\n"
                + "                              --bundle, an existing payload file is removed)\n"
                + "  -h, --help                  show this help\n"
                + "\n"
                + "Formats of this build: json cbor flightbox\n";
    }

    /** Digits only, from 1 to 1 GiB; null for anything else. */
    static @Nullable Integer parseChunkSize(String value) {
        Long chunkSize = HostTools.parseUnsigned(value);
        if (chunkSize == null || chunkSize < 1 || Long.compareUnsigned(chunkSize, MAXIMUM_CHUNK_SIZE) > 0) {
            return null;
        }
        return chunkSize.intValue();
    }

    private static CommandLineException usageError(String message) {
        HostTools.STDERR.println("Error: " + message);
        return new CommandLineException(false);
    }

    static CliArguments parseCommandLine(String[] arguments) throws CommandLineException {
        CliArguments parsed = new CliArguments();
        String inputPath = null;
        String profilePath = null;
        for (int index = 0; index < arguments.length; index++) {
            String argument = arguments[index];
            switch (argument) {
                case "-h":
                case "--help":
                    throw new CommandLineException(true);
                case "--bundle":
                    parsed.isBundle = true;
                    break;
                case "--force":
                    parsed.isForced = true;
                    break;
                case "-p":
                case "--profile":
                case "-o":
                case "--output-basename":
                case "-m":
                case "--metadata":
                case "--format":
                case "--chunk-size":
                    if (index + 1 >= arguments.length) {
                        throw usageError("option " + argument + " needs a value");
                    }
                    String value = arguments[++index];
                    if (argument.equals("-p") || argument.equals("--profile")) {
                        profilePath = value;
                    } else if (argument.equals("-o") || argument.equals("--output-basename")) {
                        parsed.outputBasename = value;
                    } else if (argument.equals("-m") || argument.equals("--metadata")) {
                        parsed.metadataPath = value;
                    } else if (argument.equals("--format")) {
                        if (HostTools.equalsIgnoringAsciiCase(value, "flightbox")) {
                            parsed.documentFormat = DocumentFormat.CBOR;
                            parsed.isFlightboxFile = true;
                        } else {
                            DocumentFormat format = HostTools.parseDocumentFormat(value);
                            if (format == null) {
                                throw usageError("unknown format " + value + " (json, cbor or flightbox)");
                            }
                            parsed.documentFormat = format;
                            parsed.isFlightboxFile = false;
                        }
                    } else {
                        Integer chunkSize = parseChunkSize(value);
                        if (chunkSize == null) {
                            throw usageError("invalid chunk size " + value);
                        }
                        parsed.chunkSize = chunkSize;
                    }
                    break;
                default:
                    if (argument.startsWith("-") && argument.length() > 1) {
                        throw usageError("unknown option " + argument);
                    }
                    if (inputPath != null) {
                        throw usageError("unexpected argument " + argument);
                    }
                    inputPath = argument;
            }
        }
        if (inputPath == null || profilePath == null) {
            throw usageError("an input file and a profile (-p) are required");
        }
        int stdinUseCount = 0;
        for (String path : new String[] {inputPath, profilePath, parsed.metadataPath}) {
            if ("-".equals(path)) {
                stdinUseCount++;
            }
        }
        if (stdinUseCount > 1) {
            throw usageError("stdin ('-') can only be one of the input file, the profile and the metadata");
        }
        if (inputPath.equals("-") && parsed.outputBasename == null) {
            throw usageError("an output basename (-o) is required when the input is stdin");
        }
        parsed.inputPath = inputPath;
        parsed.profilePath = profilePath;
        return parsed;
    }

    static void printStatusError(String context, FlightboxStatus status, String location) {
        String message = "Error: " + context + ": " + status.getDescription() + " [" + status.getStatusName() + "]";
        if (!location.isEmpty()) {
            message += " at " + location;
        }
        HostTools.STDERR.println(message);
    }

    // OUTPUT FILES //

    /** Create a file only if nothing exists at this path. */
    private static FileChannel createNewFile(String path) throws IOException {
        return FileChannel.open(HostTools.toPath(path), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
    }

    /** A new file next to {@code finalPath}, named after it with {@code label} and a number; null if none can be. */
    private static @Nullable String createNewSiblingFile(String finalPath, String label, FileChannel[] channel) {
        for (int attempt = 0; attempt < 1000; attempt++) {
            String siblingPath = String.format(Locale.ROOT, "%s.%s-%03d", finalPath, label, attempt);
            try {
                channel[0] = createNewFile(siblingPath);
                return siblingPath;
            } catch (FileAlreadyExistsException error) {
                // A name clash: try the next number
            } catch (IOException error) {
                if (!HostTools.fileExists(siblingPath)) {
                    return null; // Not a name clash: the directory is not writable
                }
            }
        }
        return null;
    }

    /** Move a complete file to its final path, replacing what is there, in one renaming. */
    static void replaceFile(String sourcePath, String destinationPath) throws IOException {
        Files.move(
                HostTools.toPath(sourcePath), HostTools.toPath(destinationPath), StandardCopyOption.ATOMIC_MOVE);
    }

    /**
     * Move the file at {@code path} to a new name next to it ({@code path.old-NNN}), leaving nothing at {@code path}:
     * the new path, to be given to {@link #replaceFile} to put the file back.
     */
    static String moveFileAside(String path) throws IOException {
        // The name is reserved by an empty file, which the renaming replaces
        FileChannel[] reservingFile = new FileChannel[1];
        String backupPath = createNewSiblingFile(path, "old", reservingFile);
        if (backupPath == null) {
            throw new FileAlreadyExistsException(path + ".old-NNN");
        }
        reservingFile[0].close();
        try {
            replaceFile(path, backupPath);
        } catch (IOException error) {
            Files.deleteIfExists(HostTools.toPath(backupPath));
            throw error;
        }
        return backupPath;
    }

    /**
     * An output file. Without {@code --force} it is created exclusively at its final path; with {@code --force} it is
     * written to a new temporary file next to it, renamed over the final path only once complete (see {@link
     * #commitOutputs}), so that a failure never loses the existing file.
     */
    static final class CliOutput {
        final String finalPath;
        /** With {@code --force} only. */
        @Nullable String temporaryPath;

        private @Nullable FileChannel channel;
        @Nullable OutputStream stream;
        /** The file at the write path was created by this run, and is deleted on failure. */
        private boolean isCreated;

        CliOutput(String finalPath) {
            this.finalPath = finalPath;
        }

        String writePath() {
            return temporaryPath != null ? temporaryPath : finalPath;
        }

        boolean open(boolean isForced) {
            FileChannel opened = null;
            if (isForced) {
                FileChannel[] created = new FileChannel[1];
                temporaryPath = createNewSiblingFile(finalPath, "tmp", created);
                opened = created[0];
            } else {
                try {
                    opened = createNewFile(finalPath);
                } catch (IOException error) {
                    opened = null;
                }
            }
            if (opened == null) {
                temporaryPath = null;
                HostTools.STDERR.println(
                        "Error: cannot create " + finalPath + (isForced ? " (temporary file)" : " (existing file?)"));
                return false;
            }
            channel = opened;
            stream = new BufferedOutputStream(Channels.newOutputStream(opened), 64 * 1024);
            isCreated = true;
            return true;
        }

        /**
         * Write what is still buffered, have the operating system write the file to its storage device, and close
         * it: after a success, the content survives a power loss, and so does a renaming made afterwards.
         */
        boolean close() {
            OutputStream openStream = stream;
            FileChannel openChannel = channel;
            stream = null;
            channel = null;
            if (openStream == null || openChannel == null) {
                return true;
            }
            try {
                openStream.flush();
                openChannel.force(true);
                openChannel.close();
                return true;
            } catch (IOException error) {
                closeQuietly(openChannel);
                return false;
            }
        }

        /** Keep a complete output: move its temporary file to its final path (already there without --force). */
        boolean commit() {
            if (temporaryPath != null) {
                try {
                    replaceFile(temporaryPath, finalPath);
                } catch (IOException error) {
                    HostTools.STDERR.println("Error: cannot replace " + finalPath);
                    return false;
                }
                temporaryPath = null;
            }
            // Now at its final path, where it may have replaced an existing file
            isCreated = false;
            return true;
        }

        /** Leave the file written by this run where it is, under its temporary name if not committed. */
        void keep() {
            isCreated = false;
        }

        /** Close, and delete if created by this run and not committed. */
        void discard() {
            FileChannel openChannel = channel;
            stream = null;
            channel = null;
            if (openChannel != null) {
                closeQuietly(openChannel);
            }
            if (isCreated) {
                try {
                    Files.deleteIfExists(HostTools.toPath(writePath()));
                } catch (IOException error) {
                    // Left in place
                }
                isCreated = false;
            }
            temporaryPath = null;
        }

        private static void closeQuietly(FileChannel openChannel) {
            try {
                openChannel.close();
            } catch (IOException error) {
                // Already failed
            }
        }
    }

    /**
     * The payload file as the stream of an encryptor created before the file is, the encryptor validating the
     * metadata and the options: nothing is created for a rejected input. The file is opened once the encryptor exists.
     */
    private static final class PayloadOutputStream extends OutputStream {
        private final CliOutput output;

        PayloadOutputStream(CliOutput output) {
            this.output = output;
        }

        private OutputStream target() throws IOException {
            OutputStream stream = output.stream;
            if (stream == null) {
                throw new IOException("the payload file is not open");
            }
            return stream;
        }

        @Override
        public void write(int value) throws IOException {
            target().write(value);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            target().write(bytes, offset, length);
        }

        @Override
        public void flush() throws IOException {
            target().flush();
        }
    }

    /** Fill {@code buffer} from the input, short only at its end. */
    private static int readChunk(InputStream input, byte[] buffer) throws IOException {
        int length = 0;
        while (length < buffer.length) {
            int readCount = input.read(buffer, length, buffer.length - length);
            if (readCount < 0) {
                break;
            }
            length += readCount;
        }
        return length;
    }

    /**
     * Step 2 over the whole input, and its end; null after an error, already reported. The payload output, if any, is
     * opened once the encryptor is created, before anything is written to it.
     */
    private static @Nullable FinishedCryptainer encryptPayload(
            CliArguments arguments,
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            @Nullable CliOutput payloadOutput,
            InputStream input,
            byte[] chunk) {
        EncryptorOptions options = EncryptorOptions.defaults().withDocumentFormat(arguments.documentFormat);
        CryptainerEncryptor encryptor;
        try {
            encryptor = payloadOutput != null
                    ? CryptainerEncryptor.createOffloaded(profile, metadata, options, new PayloadOutputStream(payloadOutput))
                    : CryptainerEncryptor.createInline(profile, metadata, options);
        } catch (FlightboxException error) {
            printStatusError("cryptainer creation failed", error.getStatus(), "");
            return null;
        }
        try (CryptainerEncryptor openEncryptor = encryptor) {
            if (payloadOutput != null && !payloadOutput.open(arguments.isForced)) {
                return null;
            }
            return encryptChunks(arguments, openEncryptor, input, chunk);
        }
    }

    /**
     * Give the whole input to an encryptor, chunk by chunk, then finalize it; null after an error, already reported.
     * The errors of the outputs, which the encryptor throws unchanged, are reported as sink write failures.
     */
    private static @Nullable FinishedCryptainer encryptChunks(
            CliArguments arguments, CryptainerEncryptor encryptor, InputStream input, byte[] chunk) {
        while (true) {
            int readCount;
            try {
                readCount = readChunk(input, chunk);
            } catch (IOException error) {
                HostTools.STDERR.println("Error: cannot read the input file " + arguments.inputPath);
                return null;
            }
            if (readCount > 0) {
                try {
                    encryptor.encryptChunk(chunk, 0, readCount);
                } catch (FlightboxException error) {
                    printStatusError("payload encryption failed", error.getStatus(), "");
                    return null;
                } catch (IOException error) {
                    printStatusError("payload encryption failed", FlightboxStatus.SINK_WRITE_FAILURE, "");
                    return null;
                }
            }
            if (readCount < chunk.length) {
                break;
            }
        }
        try {
            return encryptor.finalizeCryptainer();
        } catch (FlightboxException error) {
            printStatusError("finalization failed", error.getStatus(), "");
        } catch (IOException error) {
            printStatusError("finalization failed", FlightboxStatus.SINK_WRITE_FAILURE, "");
        }
        return null;
    }

    /**
     * Move the complete outputs to their final paths, the payload file first and the cryptainer last. With {@code
     * --force}, what is at the path of the payload file belongs to the cryptainer being replaced, even when the new
     * one is inline: it is moved aside first, put back if an output cannot be moved, and deleted once both are. So a
     * failure leaves the existing files as they were; if they cannot be put back, nothing is deleted and the paths of
     * the previous and new files are reported. Whether it succeeded.
     */
    static boolean commitOutputs(
            CliArguments arguments, CliOutput cryptainerOutput, @Nullable CliOutput payloadOutput, String payloadPath) {
        String backupPath = null;
        if (arguments.isForced && HostTools.fileExists(payloadPath)) {
            try {
                backupPath = moveFileAside(payloadPath);
            } catch (IOException error) {
                HostTools.STDERR.println("Error: cannot replace " + payloadPath);
                return false;
            }
        }
        boolean isPayloadCommitted = false;
        boolean isCommitted = true;
        if (payloadOutput != null) {
            isPayloadCommitted = payloadOutput.commit();
            isCommitted = isPayloadCommitted;
        }
        isCommitted = isCommitted && cryptainerOutput.commit();

        if (isCommitted) {
            if (backupPath != null) {
                try {
                    Files.delete(HostTools.toPath(backupPath));
                } catch (IOException error) {
                    HostTools.STDERR.println(
                            "Warning: cannot delete " + backupPath + ", the previous version of " + payloadPath);
                }
            }
            return true;
        }
        if (!arguments.isForced) {
            return false; // Nothing was replaced, and the files created are deleted
        }
        // Back to the existing files: the previous payload file, or none
        boolean isRestored;
        try {
            if (backupPath != null) {
                replaceFile(backupPath, payloadPath);
            } else if (isPayloadCommitted) {
                Files.delete(HostTools.toPath(payloadPath));
            }
            isRestored = true;
        } catch (IOException error) {
            isRestored = false;
        }
        if (!isRestored) {
            HostTools.STDERR.println(
                    "Error: cannot restore the previous state of " + payloadPath + "; nothing was deleted:");
            if (backupPath != null) {
                HostTools.STDERR.println("  the previous payload file is " + backupPath);
            }
            if (payloadOutput != null) {
                HostTools.STDERR.println("  the new payload file is " + payloadOutput.writePath());
                payloadOutput.keep();
            }
            HostTools.STDERR.println("  the new cryptainer file is " + cryptainerOutput.writePath());
            cryptainerOutput.keep();
        }
        return false;
    }

    /**
     * Run the encryption proper: the payload file first and the cryptainer last (also renamed in that order with
     * {@code --force}), so that a new cryptainer never refers to a missing payload. Whether it succeeded.
     */
    private static boolean encrypt(
            CliArguments arguments,
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            CliOutput cryptainerOutput,
            @Nullable CliOutput payloadOutput,
            String payloadPath) {
        return withInput(arguments, (input, chunk) ->
                encryptInput(arguments, profile, metadata, cryptainerOutput, payloadOutput, payloadPath, input, chunk));
    }

    /** A use of the open input and of the buffer of a chunk; whether it succeeded. */
    private interface InputUse {
        boolean run(InputStream input, byte[] chunk);
    }

    /** Open the input and allocate the buffer of a chunk, then run {@code use}; whether everything succeeded. */
    private static boolean withInput(CliArguments arguments, InputUse use) {
        InputStream input;
        if (arguments.inputPath.equals("-")) {
            input = System.in;
        } else {
            try {
                // On POSIX systems, a directory opens and fails at the first read, as in the C and Rust tools
                input = Files.newInputStream(HostTools.toPath(arguments.inputPath));
            } catch (IOException error) {
                HostTools.STDERR.println("Error: cannot open the input file " + arguments.inputPath);
                return false;
            }
        }
        try {
            byte[] chunk;
            try {
                chunk = new byte[arguments.chunkSize];
            } catch (OutOfMemoryError error) {
                HostTools.STDERR.println("Error: out of memory");
                return false;
            }
            return use.run(input, chunk);
        } finally {
            if (input != System.in) {
                try {
                    input.close();
                } catch (IOException error) {
                    // Read to its end, or failed already
                }
            }
        }
    }

    /** {@link #encrypt} once the input is open. */
    private static boolean encryptInput(
            CliArguments arguments,
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            CliOutput cryptainerOutput,
            @Nullable CliOutput payloadOutput,
            String payloadPath,
            InputStream input,
            byte[] chunk) {
        FinishedCryptainer finished = encryptPayload(arguments, profile, metadata, payloadOutput, input, chunk);
        if (finished == null) {
            return false;
        }
        if (payloadOutput != null && !payloadOutput.close()) {
            HostTools.STDERR.println("Error: cannot write " + payloadOutput.writePath());
            return false;
        }

        if (!cryptainerOutput.open(arguments.isForced)) {
            return false;
        }
        boolean isWritten;
        try {
            OutputStream cryptainerStream = cryptainerOutput.stream;
            if (cryptainerStream == null) {
                return false;
            }
            finished.writeTo(cryptainerStream);
            isWritten = true;
        } catch (IOException error) {
            isWritten = false;
        }
        if (!cryptainerOutput.close() || !isWritten) {
            printStatusError("cryptainer writing failed", FlightboxStatus.SINK_WRITE_FAILURE, "");
            return false;
        }
        if (!commitOutputs(arguments, cryptainerOutput, payloadOutput, payloadPath)) {
            return false;
        }
        HostTools.STDOUT.println(cryptainerOutput.finalPath);
        if (payloadOutput != null) {
            HostTools.STDOUT.println(payloadOutput.finalPath);
        }
        HostTools.STDOUT.flush();
        return true;
    }

    /**
     * Refuse an output path that is one of the input files: with {@code --force}, that input would be replaced or
     * removed (and the input file read while being replaced). Only an existing output can be such a file.
     */
    private static boolean checkOutputIsNotAnInput(CliArguments arguments, String outputPath) {
        String[][] inputs = {
            {"input file", arguments.inputPath},
            {"profile", arguments.profilePath},
            {"metadata file", arguments.metadataPath},
        };
        for (String[] input : inputs) {
            String inputPath = input[1];
            if (inputPath != null && !inputPath.equals("-") && HostTools.filesAreSame(outputPath, inputPath)) {
                HostTools.STDERR.println("Error: the output file " + outputPath + " is the " + input[0]);
                return false;
            }
        }
        return true;
    }

    /** Everything after the parsing of the command line; whether it succeeded. */
    private static boolean run(CliArguments arguments, CliOutput cryptainerOutput, @Nullable CliOutput payloadOutput) {
        // Output names, refused early (nothing is generated then) when existing, or when one of the input files. The
        // payload file too when the cryptainer is inline: a file there would pass for the payload of the cryptainer,
        // so it is refused, or removed with --force
        String payloadPath = HostTools.buildPayloadPath(cryptainerOutput.finalPath);
        String[] outputPaths = {cryptainerOutput.finalPath, payloadPath};
        for (String outputPath : outputPaths) {
            if (!checkOutputIsNotAnInput(arguments, outputPath)) {
                return false;
            }
        }
        if (!arguments.isForced) {
            for (String outputPath : outputPaths) {
                if (HostTools.fileExists(outputPath)) {
                    HostTools.STDERR.println(
                            "Error: " + outputPath + " already exists (use --force to overwrite it)");
                    return false;
                }
            }
        }
        return withProfileAndMetadata(arguments, (profile, metadata) ->
                encrypt(arguments, profile, metadata, cryptainerOutput, payloadOutput, payloadPath));
    }

    /** A use of the loaded profile and metadata; whether it succeeded. */
    private interface ProfileUse {
        boolean run(DeviceProfile profile, @Nullable CryptainerMetadata metadata);
    }

    /**
     * Steps 5 and 6 of the order of operations: load the device profile and decode the metadata, if any, then run
     * {@code use}; whether everything succeeded, the errors being reported.
     */
    private static boolean withProfileAndMetadata(CliArguments arguments, ProfileUse use) {
        byte[] profileBytes;
        try {
            profileBytes = HostTools.readFile(arguments.profilePath);
        } catch (IOException | OutOfMemoryError error) {
            HostTools.STDERR.println("Error: cannot read the profile " + arguments.profilePath);
            return false;
        }
        DeviceProfile profile;
        try {
            profile = DeviceProfile.load(profileBytes);
        } catch (FlightboxException error) {
            printStatusError("invalid device profile", error.getStatus(), error.getErrorLocation());
            return false;
        }
        try (DeviceProfile openProfile = profile) {
            CryptainerMetadata metadata = null;
            if (arguments.metadataPath != null) {
                byte[] metadataBytes;
                try {
                    metadataBytes = HostTools.readFile(arguments.metadataPath);
                } catch (IOException | OutOfMemoryError error) {
                    HostTools.STDERR.println("Error: cannot read the metadata " + arguments.metadataPath);
                    return false;
                }
                // Decoded first, as the C and Rust tools do: a decoding error is "invalid metadata", and a refusal of
                // the decoded tree by the library a "cryptainer creation failed"
                try {
                    FlightboxTestSupport.checkMetadataDecoding(openProfile, metadataBytes);
                } catch (FlightboxException error) {
                    printStatusError("invalid metadata", error.getStatus(), "");
                    return false;
                }
                metadata = CryptainerMetadata.fromWaCbor(metadataBytes);
            }
            return use.run(openProfile, metadata);
        }
    }

    // FLIGHTBOX FILES //

    private static boolean isPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    /**
     * The output of {@code --format flightbox}: the destination of the library, written under the temporary name of
     * the flightbox file, and renamed to it once finished (section 3.4 of the command-line specification).
     */
    static final class FlightboxFileCliOutput implements FlightboxFileOutput {
        final String finalPath;
        final String temporaryPath;
        private final boolean isForced;
        /** From the first write of the library on. */
        private @Nullable FileChannel channel;

        private @Nullable OutputStream stream;
        /** The temporary file was created by this run, and is deleted on failure. */
        private boolean isCreated;

        /** A read-only leftover temporary file was refused, the error being printed already. */
        private boolean isRefused;

        FlightboxFileCliOutput(String finalPath, boolean isForced) {
            this.finalPath = finalPath;
            this.temporaryPath = HostTools.buildTemporaryFilePath(finalPath);
            this.isForced = isForced;
        }

        /**
         * Create the temporary file, exclusively: with {@code --force}, a leftover one is deleted first (a symbolic
         * link itself, not its target), unless it is read-only (Windows: section 3.6, step 3, of the command-line
         * specification), which is reported and kept, {@link #isRefused} telling it. On POSIX systems, it has the permissions {@code 0644} narrowed by the umask,
         * except that, with {@code --force}, it gets exactly the permission bits of the regular file it replaces from
         * its creation on, so that a private recording is never readable by others (section 3.6, step 2, of the
         * command-line specification); a symbolic link at the final path is not followed.
         */
        private void create() throws IOException {
            Path temporary = HostTools.toPath(temporaryPath);
            if (isForced && HostTools.pathIsTaken(temporaryPath)) {
                if (HostTools.isReadOnlyRegularFile(temporary)) {
                    HostTools.STDERR.println("Error: cannot replace " + temporaryPath + " (read-only file)");
                    isRefused = true;
                    throw new AccessDeniedException(temporaryPath, null, "read-only file");
                }
                Files.delete(temporary);
            }
            boolean isPosix = isPosix();
            @Nullable Set<PosixFilePermission> replacedPermissions =
                    isForced && isPosix ? getPermissionsOfRegularFile(HostTools.toPath(finalPath)) : null;
            Set<PosixFilePermission> permissions = replacedPermissions != null
                    ? replacedPermissions
                    : PosixFilePermissions.fromString("rw-r--r--");
            EnumSet<StandardOpenOption> options = EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            FileChannel opened = isPosix
                    ? FileChannel.open(temporary, options, PosixFilePermissions.asFileAttribute(permissions))
                    : FileChannel.open(temporary, options);
            isCreated = true;
            channel = opened;
            if (replacedPermissions != null) {
                // Exactly these bits, which the umask may have narrowed, before anything is written: by the path, Java
                // having no fchmod(), the JDK opening the file for reading to set them without following links, which
                // these bits may deny to the owner
                Files.setPosixFilePermissions(temporary, replacedPermissions);
            }
            stream = new BufferedOutputStream(Channels.newOutputStream(opened), 64 * 1024);
        }

        /** The permission bits of a regular file, null when nothing or something else is there (not followed). */
        private static @Nullable Set<PosixFilePermission> getPermissionsOfRegularFile(Path path) throws IOException {
            PosixFileAttributes attributes;
            try {
                attributes = Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            } catch (NoSuchFileException error) {
                return null;
            }
            return attributes.isRegularFile() ? attributes.permissions() : null;
        }

        @Override
        public void write(byte[] bytes) throws IOException {
            OutputStream openStream = stream;
            if (openStream == null) {
                create();
                openStream = stream;
                if (openStream == null) {
                    throw new IOException("the temporary file is not open");
                }
            }
            openStream.write(bytes);
        }

        @Override
        public void commit() throws IOException {
            flush();
        }

        /** Flush what is buffered and the file to its storage device, keeping it open. */
        private void flush() throws IOException {
            OutputStream openStream = stream;
            FileChannel openChannel = channel;
            if (openStream == null || openChannel == null) {
                throw new IOException("the temporary file is not open");
            }
            openStream.flush();
            openChannel.force(true);
        }

        /** Whether a read-only leftover temporary file was refused, the error being printed already. */
        boolean isRefused() {
            return isRefused;
        }

        /** Step 10: flush and close the temporary file; whether it succeeded. */
        boolean close() {
            boolean isFlushed;
            try {
                flush();
                isFlushed = true;
            } catch (IOException error) {
                isFlushed = false;
            }
            FileChannel openChannel = channel;
            stream = null;
            channel = null;
            if (openChannel != null) {
                try {
                    openChannel.close();
                } catch (IOException error) {
                    isFlushed = false;
                }
            }
            return isFlushed;
        }

        /**
         * Step 11: rename the closed temporary file to the flightbox file, replacing it only with {@code --force};
         * whether it succeeded, the error being reported.
         */
        boolean rename() {
            if (isForced ? !renameOver() : !renameWithoutReplacement()) {
                return false;
            }
            // Now the flightbox file
            isCreated = false;
            return true;
        }

        /**
         * Section 3.6, step 3 for a replaced regular file (step 2 was applied by the creation), then the renaming over
         * the flightbox file.
         */
        private boolean renameOver() {
            try {
                Path finalFile = HostTools.toPath(finalPath);
                if (HostTools.isReadOnlyRegularFile(finalFile)) {
                    HostTools.STDERR.println("Error: cannot replace " + finalPath + " (read-only file)");
                    return false;
                }
                replaceFile(temporaryPath, finalPath);
                return true;
            } catch (IOException | UnsupportedOperationException error) {
                HostTools.STDERR.println("Error: cannot replace " + finalPath);
                return false;
            }
        }

        /**
         * A hard link to the flightbox file, then the deletion of the temporary name; where hard links fail, a check
         * that nothing exists, then a renaming.
         */
        private boolean renameWithoutReplacement() {
            Path temporary;
            Path finalFile;
            try {
                temporary = HostTools.toPath(temporaryPath);
                finalFile = HostTools.toPath(finalPath);
            } catch (IOException error) {
                HostTools.STDERR.println("Error: cannot rename " + temporaryPath + " to " + finalPath);
                return false;
            }
            try {
                Files.createLink(finalFile, temporary);
            } catch (IOException | UnsupportedOperationException | SecurityException error) {
                if (error instanceof FileAlreadyExistsException || HostTools.pathIsTaken(finalPath)) {
                    HostTools.STDERR.println("Error: " + finalPath + " already exists (use --force to overwrite it)");
                    return false;
                }
                // No hard links here: Files.move checks that nothing exists, then renames
                try {
                    Files.move(temporary, finalFile);
                    return true;
                } catch (FileAlreadyExistsException moveError) {
                    HostTools.STDERR.println("Error: " + finalPath + " already exists (use --force to overwrite it)");
                } catch (IOException moveError) {
                    HostTools.STDERR.println("Error: cannot rename " + temporaryPath + " to " + finalPath);
                }
                return false;
            }
            try {
                Files.delete(temporary);
                return true;
            } catch (IOException error) {
                // Back to the state before the renaming, the temporary file being deleted afterwards
                try {
                    Files.deleteIfExists(finalFile);
                } catch (IOException deletionError) {
                    // Left in place
                }
                HostTools.STDERR.println("Error: cannot rename " + temporaryPath + " to " + finalPath);
                return false;
            }
        }

        /** Close, and delete the temporary file if created by this run and not renamed. */
        void discard() {
            FileChannel openChannel = channel;
            stream = null;
            channel = null;
            if (openChannel != null) {
                try {
                    openChannel.close();
                } catch (IOException error) {
                    // Already failed
                }
            }
            if (isCreated) {
                try {
                    Files.deleteIfExists(HostTools.toPath(temporaryPath));
                } catch (IOException error) {
                    // Left in place
                }
                isCreated = false;
            }
        }
    }

    /**
     * Step 12 with {@code --format flightbox}: have the operating system write the directory of the flightbox file to
     * its storage device, so that the renaming survives a power loss (POSIX systems; a file system which cannot
     * synchronize a directory, {@code EINVAL}, has nothing to do).
     */
    static void synchronizeDirectoryOfFile(String path) throws IOException {
        if (!isPosix()) {
            return;
        }
        Path directory = HostTools.toPath(path).toAbsolutePath().getParent();
        if (directory == null) {
            return;
        }
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException error) {
            String message = error.getMessage();
            if (message == null || !message.contains("Invalid argument")) {
                throw error;
            }
        }
    }

    /** Everything after the parsing of the command line, with {@code --format flightbox}; whether it succeeded. */
    private static boolean runFlightboxFile(CliArguments arguments, FlightboxFileCliOutput output) {
        String[] outputPaths = {output.finalPath, output.temporaryPath};
        for (String outputPath : outputPaths) {
            if (!checkOutputIsNotAnInput(arguments, outputPath)) {
                return false;
            }
        }
        if (!arguments.isForced) {
            for (String outputPath : outputPaths) {
                if (HostTools.pathIsTaken(outputPath)) {
                    HostTools.STDERR.println(
                            "Error: " + outputPath + " already exists (use --force to overwrite it)");
                    return false;
                }
            }
        }
        return withProfileAndMetadata(arguments, (profile, metadata) -> withInput(arguments, (input, chunk) -> {
            CryptainerEncryptor encryptor;
            try {
                // The documents of a flightbox file are WA-CBOR whatever the options say
                encryptor = CryptainerEncryptor.createFlightboxFile(profile, metadata, EncryptorOptions.defaults(), output);
            } catch (FlightboxException error) {
                // A read-only leftover temporary file, refused at the first write of the library, is reported already
                if (output.isRefused()) {
                    return false;
                }
                printStatusError("cryptainer creation failed", error.getStatus(), "");
                return false;
            }
            try (CryptainerEncryptor openEncryptor = encryptor) {
                if (encryptChunks(arguments, openEncryptor, input, chunk) == null) {
                    return false;
                }
            }
            if (!output.close()) {
                HostTools.STDERR.println("Error: cannot write " + output.temporaryPath);
                return false;
            }
            if (!output.rename()) {
                return false;
            }
            try {
                synchronizeDirectoryOfFile(output.finalPath);
            } catch (IOException error) {
                HostTools.STDERR.println("Error: cannot synchronize the directory of " + output.finalPath);
                return false;
            }
            HostTools.STDOUT.println(output.finalPath);
            HostTools.STDOUT.flush();
            return true;
        }));
    }

    /**
     * Run the tool.
     *
     * @param commandLine the arguments
     */
    public static void main(String[] commandLine) {
        HostTools.useInstalledNativeLibrary();
        System.exit(runCommandLine(commandLine));
    }

    static int runCommandLine(String[] commandLine) {
        CliArguments arguments;
        try {
            arguments = parseCommandLine(commandLine);
        } catch (CommandLineException error) {
            if (error.isHelp) {
                HostTools.STDOUT.print(usage());
                HostTools.STDOUT.flush();
                return HostTools.EXIT_SUCCESS;
            }
            HostTools.STDERR.print(usage());
            HostTools.STDERR.flush();
            return HostTools.EXIT_USAGE_ERROR;
        }
        // The name of the outputs in Unicode NFC, before the suffix handling; directories and inputs are used as given
        String basename = HostTools.pathWithNfcName(
                arguments.outputBasename != null ? arguments.outputBasename : arguments.inputPath);
        if (arguments.isFlightboxFile) {
            String flightboxFilePath = HostTools.buildFlightboxFilePath(basename);
            if (flightboxFilePath == null) {
                HostTools.STDERR.println("Error: invalid output basename");
                return HostTools.EXIT_FAILURE;
            }
            FlightboxFileCliOutput output = new FlightboxFileCliOutput(flightboxFilePath, arguments.isForced);
            boolean isSuccessful = runFlightboxFile(arguments, output);
            // On failure, delete the temporary file if this run created it
            output.discard();
            return isSuccessful ? HostTools.EXIT_SUCCESS : HostTools.EXIT_FAILURE;
        }
        String cryptainerPath = HostTools.buildCryptainerPath(basename, arguments.documentFormat);
        if (cryptainerPath == null) {
            HostTools.STDERR.println("Error: invalid output basename");
            return HostTools.EXIT_FAILURE;
        }
        CliOutput payloadOutput = arguments.isBundle ? null : new CliOutput(HostTools.buildPayloadPath(cryptainerPath));
        CliOutput cryptainerOutput = new CliOutput(cryptainerPath);

        boolean isSuccessful = run(arguments, cryptainerOutput, payloadOutput);
        // On failure, delete what this run created and did not move to a final path, cryptainer first
        cryptainerOutput.discard();
        if (payloadOutput != null) {
            payloadOutput.discard();
        }
        return isSuccessful ? HostTools.EXIT_SUCCESS : HostTools.EXIT_FAILURE;
    }
}
