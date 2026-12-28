// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.text.Normalizer;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Cryptainer files written from a stream, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14)
 * of the encryptor specification (design D14), and those of section 5.1 of the flightbox file format specification
 * for a flightbox file:
 *
 * <ul>
 *   <li>the basename is converted to Unicode NFC (CLI specification section 2.5), so that a name has the same bytes
 *       whatever the system which typed it; the directory is used as given;
 *   <li>a trailing {@code .crypt}, {@code .crypt.json}, {@code .crypt.cbor} or {@code .flightbox} suffix of the
 *       basename, in any letter case (only ASCII letters being folded), is stripped, and the lowercase suffix of the
 *       layout and format is appended, followed by {@code .payload} for the payload file;
 *   <li>files are created exclusively: an existing file is never overwritten, but refused with a {@code
 *       java.nio.file.FileAlreadyExistsException} (a plain {@link IOException} on Android 7, API levels 24 and 25,
 *       which lack {@code java.nio.file});
 *   <li>the payload file is complete, flushed and synchronized to storage before the cryptainer file is created;
 *   <li>a flightbox file is written under its name followed by {@code ~}, created at the first write, committed
 *       after its head and after its tail, then renamed to its name without replacing a file of that name;
 *   <li>on any failure, the files created are deleted and the exception is thrown.
 * </ul>
 *
 * <p>Apps writing through Android's {@code ContentResolver} or the Storage Access Framework use the streams of {@link
 * CryptainerEncryptor}, or a {@link FlightboxFileOutput} of their own, instead.
 */
public final class CryptainerFiles {
    private static final String[] STRIPPED_SUFFIXES = {".crypt.json", ".crypt.cbor", ".crypt", ".flightbox"};

    private CryptainerFiles() {}

    /**
     * A basename in Unicode NFC without its trailing cryptainer suffix. The basename is converted to NFC first, as by
     * {@link #cryptainerFileName} (a basename holding an unpaired surrogate is used as given), then a trailing {@code
     * .crypt}, {@code .crypt.json}, {@code .crypt.cbor} or {@code .flightbox}, in any letter case, is removed, once.
     * Only the ASCII letters of the basename are folded: other characters never prevent the match, and a non-ASCII
     * letter never matches a letter of a suffix (CLI specification section 3.3). {@code Clip.CRYPT.JSON} and {@code
     * Clip.FlightBox} give {@code Clip}, {@code Clip.crypt.crypt} gives {@code Clip.crypt}, and {@code Clip.mp4} is
     * unchanged; "Izmir.crypt" written with a capital dotted I (U+0130, whose lowercase form is longer) gives "Izmir"
     * with that letter, while "Clip.FLIGHTBOX" written with that letter keeps its suffix.
     *
     * @param basename the basename
     * @return the basename in NFC without its cryptainer suffix, possibly empty
     */
    public static String normalizeCryptainerBasename(String basename) {
        Objects.requireNonNull(basename, "basename");
        String name = nfcName(basename);
        for (String suffix : STRIPPED_SUFFIXES) {
            if (endsWithIgnoringAsciiCase(name, suffix)) {
                return name.substring(0, name.length() - suffix.length());
            }
        }
        return name;
    }

    /**
     * Whether a name ends with a lowercase ASCII suffix, the letters {@code A} to {@code Z} of the name being folded
     * to lowercase, and no other character. The suffixes start with a dot, so a match never cuts a surrogate pair.
     */
    private static boolean endsWithIgnoringAsciiCase(String name, String suffix) {
        int start = name.length() - suffix.length();
        if (start < 0) {
            return false;
        }
        for (int index = 0; index < suffix.length(); ++index) {
            char character = name.charAt(start + index);
            if (character >= 'A' && character <= 'Z') {
                character = (char) (character + ('a' - 'A'));
            }
            if (character != suffix.charAt(index)) {
                return false;
            }
        }
        return true;
    }

    /**
     * The cryptainer file name of a basename: the normalized basename ({@link #normalizeCryptainerBasename}) followed
     * by the cryptainer suffix of the format. {@code Clip} and {@code Clip.CRYPT.JSON} both give {@code
     * Clip.crypt.cbor} in WA-CBOR. The basename is converted to Unicode NFC before its suffix is handled: "e" followed
     * by U+0301 becomes U+00E9 (NFC, not NFKC: compatibility characters such as U+FB01 are kept). A basename holding
     * an unpaired surrogate is used as given.
     *
     * @param basename the basename, without directory
     * @param format the document format
     * @return the file name
     * @throws IllegalArgumentException when the basename is empty once normalized, or holds a path separator
     */
    public static String cryptainerFileName(String basename, DocumentFormat format) {
        Objects.requireNonNull(format, "format");
        return fileNameStem(basename) + format.getCryptainerSuffix();
    }

    /**
     * The flightbox file name of a basename: the normalized basename ({@link #normalizeCryptainerBasename}) followed
     * by {@link CryptainerEncryptor#FLIGHTBOX_FILE_SUFFIX}. {@code Clip}, {@code Clip.crypt.cbor} and {@code
     * Clip.FlightBox} all give {@code Clip.flightbox}. The basename is converted to Unicode NFC, as by {@link
     * #cryptainerFileName}.
     *
     * @param basename the basename, without directory
     * @return the file name
     * @throws IllegalArgumentException when the basename is empty once normalized, or holds a path separator
     */
    public static String flightboxFileName(String basename) {
        return fileNameStem(basename) + CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX;
    }

    private static String fileNameStem(String basename) {
        Objects.requireNonNull(basename, "basename");
        if (basename.indexOf('/') >= 0 || basename.indexOf(File.separatorChar) >= 0) {
            throw new IllegalArgumentException("the basename " + basename + " holds a path separator");
        }
        String stem = normalizeCryptainerBasename(basename);
        if (stem.isEmpty()) {
            throw new IllegalArgumentException("the basename " + basename + " is empty once its suffix is stripped");
        }
        return stem;
    }

    /**
     * Encrypt everything {@code source} gives into files of {@code directory}, in the given layout. The source is read
     * to its end and not closed.
     *
     * <p>In the flightbox file layout, the file is written under its name followed by {@link
     * CryptainerEncryptor#TEMPORARY_FILE_SUFFIX} ({@code ~}), created exclusively at the first write of the encryptor,
     * so that a creation failing its checks creates no file. It is committed to its storage device after the head and
     * after the tail ({@link FileOutputStream#getFD()} then {@code sync()}), each chunk being handed to the operating
     * system as it is written, and it is then renamed to its final name without replacing a file of that name, which
     * another process may have created meanwhile:
     *
     * <ul>
     *   <li>on Windows, {@code java.nio.file.Files.move} without {@code REPLACE_EXISTING}, a {@code MoveFileEx} without
     *       replacement;
     *   <li>elsewhere, a hard link to the final name, then the deletion of the temporary name; where hard links are
     *       refused (some file systems, and the app directories of Android 10 and later), and on Android 7 (API levels
     *       24 and 25, which lack {@code java.nio.file}), the absence of the final file is checked before a plain
     *       rename, leaving a race with a file created in between.
     * </ul>
     *
     * <p>The directory is then synchronized, except on Windows and Android 7, whose Java API cannot.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options; their document format is ignored in the flightbox file layout, whose documents
     *     are WA-CBOR
     * @param source the payload
     * @param directory the directory of the files
     * @param basename the basename of the files, whose cryptainer suffix is replaced by that of the layout and format
     * @param layout the layout of the files
     * @return the cryptainer file (the flightbox file in the flightbox file layout), and the payload file when
     *     offloaded: the same path followed by {@code .payload}
     * @throws IOException when an output file exists (the temporary {@code ~} file included), a {@code
     *     java.nio.file.FileAlreadyExistsException} (except on Android 7, see the class documentation) thrown before
     *     anything is encrypted, or when the flightbox file appears before its renaming, leaving that file unchanged;
     *     or when the source or a file fails, the errors of a flightbox file being thrown unchanged, even at the
     *     creation of the encryptor; the files created are then deleted
     * @throws FlightboxException when the encryptor refuses the metadata or the options, or fails; the files created
     *     are then deleted
     */
    public static EncryptedFiles encryptToFiles(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            InputStream source,
            File directory,
            String basename,
            CryptainerLayout layout)
            throws FlightboxException, IOException {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(directory, "directory");
        Objects.requireNonNull(layout, "layout");
        if (layout == CryptainerLayout.FLIGHTBOX_FILE) {
            return encryptToFlightboxFile(
                    profile, metadata, options, source, new File(directory, flightboxFileName(basename)));
        }
        boolean offloaded = layout == CryptainerLayout.OFFLOADED;
        File cryptainerFile = new File(directory, cryptainerFileName(basename, options.getDocumentFormat()));
        File payloadFile = new File(cryptainerFile.getPath() + CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX);
        refuseExisting(cryptainerFile);
        if (offloaded) {
            refuseExisting(payloadFile);
        }
        boolean succeeded = false;
        boolean payloadFileCreated = false;
        boolean cryptainerFileCreated = false;
        try {
            FinishedCryptainer cryptainer;
            if (offloaded) {
                createExclusively(payloadFile);
                payloadFileCreated = true;
                try (FileOutputStream payloadStream = new FileOutputStream(payloadFile)) {
                    try (CryptainerEncryptor encryptor =
                            CryptainerEncryptor.createOffloaded(profile, metadata, options, payloadStream)) {
                        encryptor.encryptAll(source);
                        cryptainer = encryptor.finalizeCryptainer();
                    }
                    payloadStream.getFD().sync();
                }
            } else {
                try (CryptainerEncryptor encryptor = CryptainerEncryptor.createInline(profile, metadata, options)) {
                    encryptor.encryptAll(source);
                    cryptainer = encryptor.finalizeCryptainer();
                }
            }
            createExclusively(cryptainerFile);
            cryptainerFileCreated = true;
            try (FileOutputStream cryptainerStream = new FileOutputStream(cryptainerFile)) {
                cryptainer.writeTo(cryptainerStream);
                cryptainerStream.flush();
                cryptainerStream.getFD().sync();
            }
            succeeded = true;
            return new EncryptedFiles(cryptainerFile, offloaded ? payloadFile : null);
        } finally {
            if (!succeeded) {
                if (cryptainerFileCreated) {
                    deleteQuietly(cryptainerFile);
                }
                if (payloadFileCreated) {
                    deleteQuietly(payloadFile);
                }
            }
        }
    }

    /** The Unicode NFC form of a name, or the name as given when it holds an unpaired surrogate. */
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

    /** {@link #encryptToFiles} in the flightbox file layout, writing {@code flightboxFile}. */
    private static EncryptedFiles encryptToFlightboxFile(
            DeviceProfile profile,
            @Nullable CryptainerMetadata metadata,
            EncryptorOptions options,
            InputStream source,
            File flightboxFile)
            throws FlightboxException, IOException {
        File temporaryFile = new File(flightboxFile.getPath() + CryptainerEncryptor.TEMPORARY_FILE_SUFFIX);
        refuseExisting(flightboxFile);
        refuseExisting(temporaryFile);
        TemporaryFileOutput output = new TemporaryFileOutput(temporaryFile);
        boolean succeeded = false;
        boolean renamed = false;
        try {
            CryptainerEncryptor encryptor;
            try {
                encryptor = CryptainerEncryptor.createFlightboxFile(profile, metadata, options, output);
            } catch (FlightboxException error) {
                // The creation wraps the errors of its output: those of the file are thrown as they are
                Throwable cause = error.getCause();
                if (cause instanceof IOException) {
                    throw (IOException) cause;
                }
                throw error;
            }
            try (CryptainerEncryptor openEncryptor = encryptor) {
                openEncryptor.encryptAll(source);
                openEncryptor.finalizeCryptainer();
            }
            output.close();
            renameWithoutReplacement(temporaryFile, flightboxFile);
            renamed = true;
            synchronizeDirectory(flightboxFile);
            succeeded = true;
            return new EncryptedFiles(flightboxFile, null);
        } finally {
            if (!succeeded) {
                output.closeQuietly();
                if (renamed) {
                    deleteQuietly(flightboxFile);
                } else if (output.isCreated()) {
                    deleteQuietly(temporaryFile);
                }
            }
        }
    }

    /**
     * The output of a flightbox file written under its temporary name: the file is created exclusively at the first
     * write, its bytes are handed to the operating system as they are written, and committed with {@code sync()}.
     */
    private static final class TemporaryFileOutput implements FlightboxFileOutput {
        private final File file;
        private @Nullable FileOutputStream stream;
        private boolean created;

        TemporaryFileOutput(File file) {
            this.file = file;
        }

        @Override
        public void write(byte[] bytes) throws IOException {
            FileOutputStream openStream = stream;
            if (openStream == null) {
                createExclusively(file);
                created = true;
                openStream = new FileOutputStream(file);
                stream = openStream;
            }
            openStream.write(bytes);
        }

        @Override
        public void commit() throws IOException {
            FileOutputStream openStream = stream;
            if (openStream != null) {
                openStream.getFD().sync();
            }
        }

        boolean isCreated() {
            return created;
        }

        void close() throws IOException {
            FileOutputStream openStream = stream;
            stream = null;
            if (openStream != null) {
                openStream.close();
            }
        }

        void closeQuietly() {
            try {
                close();
            } catch (IOException error) {
                // The error thrown is the original one
            }
        }
    }

    private static void refuseExisting(File file) throws IOException {
        if (file.exists() || isLink(file)) {
            throw fileExistsError(file);
        }
    }

    private static void createExclusively(File file) throws IOException {
        if (!file.createNewFile()) {
            throw fileExistsError(file);
        }
    }

    /** Whether a file is a symbolic link, even a dangling one, which {@link File#exists()} does not see. */
    private static boolean isLink(File file) {
        return hasJavaNioFile() && JavaNioFiles.isSymbolicLink(file);
    }

    /**
     * Rename a file without replacing a file of the target name, as documented by {@link #encryptToFiles}.
     *
     * @throws IOException a file-exists error when the target exists, or the error of the renaming
     */
    static void renameWithoutReplacement(File source, File target) throws IOException {
        if (hasJavaNioFile()) {
            JavaNioFiles.renameWithoutReplacement(source, target);
            return;
        }
        if (target.exists()) {
            throw fileExistsError(target);
        }
        if (!source.renameTo(target)) {
            throw new IOException("cannot rename " + source.getPath() + " to " + target.getPath());
        }
    }

    /**
     * Commit the directory of a file to its storage device, so that a renaming survives a power loss: on POSIX
     * systems with {@code java.nio.file}, not on Windows, whose directories cannot be opened so, nor on Android 7. A
     * file system whose directories cannot be synchronized ({@code EINVAL}) has nothing to synchronize.
     */
    static void synchronizeDirectory(File file) throws IOException {
        if (hasJavaNioFile() && !isWindows()) {
            JavaNioFiles.synchronizeDirectory(file);
        }
    }

    /**
     * The file operations through {@code java.nio.file}, apart so that their classes are only resolved where {@link
     * #hasJavaNioFile()} tells they are there (Android API level 26 and later, every desktop JVM), hence the lint
     * suppression.
     */
    @SuppressWarnings("NewApi")
    private static final class JavaNioFiles {
        private JavaNioFiles() {}

        static boolean isSymbolicLink(File file) {
            return Files.isSymbolicLink(file.toPath());
        }

        static void renameWithoutReplacement(File source, File target) throws IOException {
            Path sourcePath = source.toPath();
            Path targetPath = target.toPath();
            if (isWindows()) {
                // MoveFileEx without MOVEFILE_REPLACE_EXISTING: a FileAlreadyExistsException when the target exists
                Files.move(sourcePath, targetPath);
                return;
            }
            try {
                Files.createLink(targetPath, sourcePath);
            } catch (FileAlreadyExistsException error) {
                throw error;
            } catch (IOException | UnsupportedOperationException | SecurityException error) {
                // No hard links here: Files.move checks that the target is absent, then calls rename()
                if (Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw fileExistsError(target);
                }
                Files.move(sourcePath, targetPath);
                return;
            }
            try {
                Files.delete(sourcePath);
            } catch (IOException error) {
                deleteQuietly(target);
                throw error;
            }
        }

        static void synchronizeDirectory(File file) throws IOException {
            File directory = file.getAbsoluteFile().getParentFile();
            if (directory == null) {
                return;
            }
            try (FileChannel channel = FileChannel.open(directory.toPath(), StandardOpenOption.READ)) {
                channel.force(true);
            } catch (IOException error) {
                String message = error.getMessage();
                if (message == null || !message.contains("Invalid argument")) {
                    throw error;
                }
            }
        }
    }

    private static boolean isWindows() {
        return File.separatorChar == '\\';
    }

    /**
     * Whether {@code java.nio.file} is available: everywhere but on Android 7 (API levels 24 and 25), detected by
     * {@code java.vm.name} being {@code Dalvik}, as {@link NativeLibraryLoader} does, and by the API level.
     */
    static boolean hasJavaNioFile() {
        if (!"Dalvik".equals(System.getProperty("java.vm.name"))) {
            return true;
        }
        try {
            return Class.forName("android.os.Build$VERSION").getField("SDK_INT").getInt(null) >= 26;
        } catch (ReflectiveOperationException | LinkageError error) {
            return false;
        }
    }

    /**
     * The error of an existing output file: a {@code java.nio.file.FileAlreadyExistsException}, built by reflection
     * since Android lacks the class below API level 26, where a plain {@link IOException} is returned instead.
     */
    static IOException fileExistsError(File file) {
        String path = file.getPath();
        try {
            return (IOException) Class.forName("java.nio.file.FileAlreadyExistsException")
                    .getConstructor(String.class, String.class, String.class)
                    .newInstance(path, null, "already exists");
        } catch (ReflectiveOperationException | LinkageError | ClassCastException error) {
            return new IOException(path + ": already exists");
        }
    }

    private static void deleteQuietly(File file) {
        if (!file.delete() && file.exists()) {
            file.deleteOnExit();
        }
    }
}
