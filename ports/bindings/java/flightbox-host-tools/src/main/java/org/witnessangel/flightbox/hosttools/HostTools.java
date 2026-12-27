// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox.hosttools;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.DosFileAttributes;
import java.security.CodeSource;
import java.text.Normalizer;
import org.jspecify.annotations.Nullable;
import org.witnessangel.flightbox.CryptainerEncryptor;
import org.witnessangel.flightbox.DocumentFormat;

/**
 * What the two host tools share (design D16): the native library of the installation, the standard streams in
 * UTF-8, the naming of the output files and the parsing of the arguments, as in the C and Rust tools of the same
 * names ({@code ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs}).
 */
final class HostTools {
    /** The system property naming the native library file, read by the wrapper's loader. */
    static final String LIBRARY_PATH_PROPERTY = "org.witnessangel.flightbox.library.path";

    static final int EXIT_SUCCESS = 0;
    static final int EXIT_FAILURE = 1;
    static final int EXIT_USAGE_ERROR = 2;

    /** Standard output and error in UTF-8, whatever the console code page, as the C and Rust tools write them. */
    static final PrintStream STDOUT = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);

    static final PrintStream STDERR = new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8);

    private static final String[] TYPED_SUFFIXES = {".crypt.json", ".crypt.cbor", ".crypt", ".flightbox"};

    private HostTools() {}

    /**
     * Have the wrapper load the test-support library installed next to the JARs (the {@code lib} directory of the
     * installation), unless the system property {@value #LIBRARY_PATH_PROPERTY} already names one.
     */
    static void useInstalledNativeLibrary() {
        String configured = System.getProperty(LIBRARY_PATH_PROPERTY);
        if (configured != null && !configured.isEmpty()) {
            return;
        }
        CodeSource codeSource = HostTools.class.getProtectionDomain().getCodeSource();
        if (codeSource == null) {
            return;
        }
        try {
            Path location = Paths.get(codeSource.getLocation().toURI());
            Path directory = Files.isDirectory(location) ? location : location.getParent();
            if (directory == null) {
                return;
            }
            Path library = directory.resolve(System.mapLibraryName("wa_flightbox_ffi"));
            if (Files.isRegularFile(library)) {
                System.setProperty(LIBRARY_PATH_PROPERTY, library.toAbsolutePath().toString());
            }
        } catch (URISyntaxException | IllegalArgumentException error) {
            // The wrapper's own search then applies
        }
    }

    /** {@code json} or {@code cbor}, in any ASCII letter case; null for anything else. */
    static @Nullable DocumentFormat parseDocumentFormat(String name) {
        if (equalsIgnoringAsciiCase(name, "json")) {
            return DocumentFormat.EXTENDED_JSON;
        }
        if (equalsIgnoringAsciiCase(name, "cbor")) {
            return DocumentFormat.CBOR;
        }
        return null;
    }

    /** The name of a format in the arguments and outputs of the tools. */
    static String documentFormatName(DocumentFormat format) {
        return format == DocumentFormat.CBOR ? "cbor" : "json";
    }

    static boolean equalsIgnoringAsciiCase(String text, String lowercase) {
        if (text.length() != lowercase.length()) {
            return false;
        }
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character >= 'A' && character <= 'Z') {
                character = (char) (character - 'A' + 'a');
            }
            if (character != lowercase.charAt(index)) {
                return false;
            }
        }
        return true;
    }

    /**
     * The path of the cryptainer file of an output basename (encryptor specification, section 9, and section 3.3 of
     * the command-line specification): a trailing {@code .crypt}, {@code .crypt.json}, {@code .crypt.cbor} or {@code
     * .flightbox}, in any ASCII letter case, is replaced by the suffix of the format. Null when nothing is left to name
     * the file, or on Windows when its file name holds a colon.
     */
    static @Nullable String buildCryptainerPath(String basename, DocumentFormat format) {
        String stem = buildStem(basename);
        return stem == null ? null : stem + format.getCryptainerSuffix();
    }

    /**
     * The path of the flightbox file of an output basename: its suffix replaced as by {@link #buildCryptainerPath}, by
     * {@code .flightbox}. Null when nothing is left to name the file, or on Windows when its file name holds a colon.
     */
    static @Nullable String buildFlightboxFilePath(String basename) {
        String stem = buildStem(basename);
        return stem == null ? null : stem + CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX;
    }

    /** The temporary path of a flightbox file being written: the flightbox file followed by {@code ~}. */
    static String buildTemporaryFilePath(String flightboxFilePath) {
        return flightboxFilePath + CryptainerEncryptor.TEMPORARY_FILE_SUFFIX;
    }

    /**
     * An output basename without its typed suffix (section 3.3 of the command-line specification); null when nothing is
     * left to name a file, and on Windows when the file name (what follows the last {@code /} or {@code \}) holds
     * {@code :}, which would name an NTFS alternate data stream ({@code name:stream}) or a path relative to the
     * current directory of a drive ({@code C:clip}).
     */
    private static @Nullable String buildStem(String basename) {
        String stem = basename;
        for (String typedSuffix : TYPED_SUFFIXES) {
            if (stem.length() >= typedSuffix.length()
                    && equalsIgnoringAsciiCase(stem.substring(stem.length() - typedSuffix.length()), typedSuffix)) {
                stem = stem.substring(0, stem.length() - typedSuffix.length());
                break;
            }
        }
        if (stem.isEmpty() || stem.endsWith("/") || stem.endsWith("\\")) {
            return null;
        }
        if (File.separatorChar == '\\'
                && stem.indexOf(':', Math.max(stem.lastIndexOf('/'), stem.lastIndexOf('\\')) + 1) >= 0) {
            return null; // A colon in the directory part is left to the system
        }
        return stem;
    }

    /**
     * The Unicode Normalization Form C of a name (CLI specification section 2.5): "e" followed by U+0301 becomes
     * U+00E9, so that a name has the same bytes whatever the system which typed it. NFC, not NFKC: compatibility
     * characters such as U+FB01 are kept. A name holding an unpaired surrogate is returned as given.
     */
    static String nfcName(String name) {
        if (Normalizer.isNormalized(name, Normalizer.Form.NFC)) {
            return name;
        }
        for (int index = 0; index < name.length(); ++index) {
            char character = name.charAt(index);
            if (Character.isHighSurrogate(character)
                    && index + 1 < name.length()
                    && Character.isLowSurrogate(name.charAt(index + 1))) {
                ++index;
            } else if (Character.isSurrogate(character)) {
                return name; // An unpaired surrogate: not valid Unicode, used as given
            }
        }
        return Normalizer.normalize(name, Normalizer.Form.NFC);
    }

    /**
     * {@code path} with its last component (after the last {@code /}, or {@code /} or {@code \} on Windows) converted
     * by {@link #nfcName}: the directory part designates existing directories, so it is kept as given.
     */
    static String pathWithNfcName(String path) {
        int nameStart = path.lastIndexOf('/') + 1;
        if (File.separatorChar == '\\') {
            nameStart = Math.max(nameStart, path.lastIndexOf('\\') + 1);
        }
        return path.substring(0, nameStart) + nfcName(path.substring(nameStart));
    }

    /** The path of the offloaded payload file of a cryptainer file. */
    static String buildPayloadPath(String cryptainerPath) {
        return cryptainerPath + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX;
    }

    /** Digits only, as an unsigned 64-bit value; null for anything else, or beyond 2^64 - 1. */
    static @Nullable Long parseUnsigned(String text) {
        if (text.isEmpty()) {
            return null;
        }
        for (int index = 0; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character < '0' || character > '9') {
                return null;
            }
        }
        try {
            return Long.parseUnsignedLong(text);
        } catch (NumberFormatException error) {
            return null;
        }
    }

    /** A path of the command line; an {@link IOException} for one that the file system cannot name. */
    static Path toPath(String path) throws IOException {
        try {
            return Paths.get(path);
        } catch (InvalidPathException error) {
            throw new IOException(error.getMessage(), error);
        }
    }

    /** The whole content of a file, or of the standard input for {@code -}. */
    static byte[] readFile(String path) throws IOException {
        if (path.equals("-")) {
            return readAll(System.in);
        }
        return Files.readAllBytes(toPath(path));
    }

    private static byte[] readAll(InputStream input) throws IOException {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        byte[] buffer = new byte[64 * 1024];
        int length;
        while ((length = input.read(buffer)) >= 0) {
            content.write(buffer, 0, length);
        }
        return content.toByteArray();
    }

    /** Whether something exists at this path, symbolic links being followed. */
    static boolean fileExists(String path) {
        try {
            return Files.exists(toPath(path));
        } catch (IOException error) {
            return false;
        }
    }

    /** Whether anything is at this path, a symbolic link being that thing (dangling or not). */
    static boolean pathIsTaken(String path) {
        try {
            return Files.exists(toPath(path), LinkOption.NOFOLLOW_LINKS);
        } catch (IOException error) {
            return false;
        }
    }

    /**
     * Whether a regular file is at this path with the read-only attribute of Windows, which the tools refuse to replace
     * or delete (section 3.6, step 3, of the CLI specification); a symbolic link is not followed. False on POSIX
     * systems, which have no such attribute, and when nothing is there.
     */
    static boolean isReadOnlyRegularFile(Path path) throws IOException {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return false;
        }
        DosFileAttributes attributes;
        try {
            attributes = Files.readAttributes(path, DosFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException error) {
            return false;
        }
        return attributes.isRegularFile() && attributes.isReadOnly();
    }

    /** Whether both paths lead to the same existing file, under any name (relative paths, links). */
    static boolean filesAreSame(String pathA, String pathB) {
        try {
            Path a = toPath(pathA);
            Path b = toPath(pathB);
            // Files.isSameFile is true for equal paths without looking at the file system
            return Files.exists(a) && Files.exists(b) && Files.isSameFile(a, b);
        } catch (IOException | SecurityException error) {
            return false;
        }
    }
}
