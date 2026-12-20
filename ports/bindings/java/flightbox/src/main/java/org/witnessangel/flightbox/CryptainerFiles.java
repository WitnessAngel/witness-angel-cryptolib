// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Cryptainer files written from a stream, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14)
 * of the encryptor specification (design D14):
 *
 * <ul>
 *   <li>a trailing {@code .crypt}, {@code .crypt.json} or {@code .crypt.cbor} suffix of the basename, in any letter
 *       case, is stripped, and the lowercase suffix of the format is appended, followed by {@code .payload} for the
 *       payload file;
 *   <li>files are created exclusively: an existing file is never overwritten, but refused with a {@code
 *       java.nio.file.FileAlreadyExistsException} (a plain {@link IOException} on Android 7, API levels 24 and 25,
 *       which lack {@code java.nio.file});
 *   <li>the payload file is complete, flushed and synchronized to storage before the cryptainer file is created;
 *   <li>on any failure, the files created are deleted and the exception is thrown.
 * </ul>
 *
 * <p>Apps writing through Android's {@code ContentResolver} or the Storage Access Framework use the streams of {@link
 * CryptainerEncryptor} instead.
 */
public final class CryptainerFiles {
    private static final String[] STRIPPED_SUFFIXES = {".crypt.json", ".crypt.cbor", ".crypt"};

    private CryptainerFiles() {}

    /**
     * A basename without its trailing cryptainer suffix: {@code .crypt}, {@code .crypt.json} or {@code .crypt.cbor},
     * in any letter case, is removed, once. {@code Clip.CRYPT.JSON} gives {@code Clip}, {@code Clip.crypt.crypt}
     * gives {@code Clip.crypt}, and {@code Clip.mp4} is unchanged.
     *
     * @param basename the basename
     * @return the basename without its cryptainer suffix, possibly empty
     */
    public static String normalizeCryptainerBasename(String basename) {
        Objects.requireNonNull(basename, "basename");
        String lowercase = basename.toLowerCase(Locale.ROOT);
        if (lowercase.length() == basename.length()) {
            for (String suffix : STRIPPED_SUFFIXES) {
                if (lowercase.endsWith(suffix)) {
                    return basename.substring(0, basename.length() - suffix.length());
                }
            }
        }
        return basename;
    }

    /**
     * The cryptainer file name of a basename: the normalized basename ({@link #normalizeCryptainerBasename}) followed
     * by the cryptainer suffix of the format. {@code Clip} and {@code Clip.CRYPT.JSON} both give {@code
     * Clip.crypt.cbor} in WA-CBOR.
     *
     * @param basename the basename, without directory
     * @param format the document format
     * @return the file name
     * @throws IllegalArgumentException when the basename is empty once normalized, or holds a path separator
     */
    public static String cryptainerFileName(String basename, DocumentFormat format) {
        Objects.requireNonNull(basename, "basename");
        Objects.requireNonNull(format, "format");
        if (basename.indexOf('/') >= 0 || basename.indexOf(File.separatorChar) >= 0) {
            throw new IllegalArgumentException("the basename " + basename + " holds a path separator");
        }
        String stem = normalizeCryptainerBasename(basename);
        if (stem.isEmpty()) {
            throw new IllegalArgumentException("the basename " + basename + " is empty once its suffix is stripped");
        }
        return stem + format.getCryptainerSuffix();
    }

    /**
     * Encrypt everything {@code source} gives into a cryptainer file of {@code directory}, and its payload file when
     * offloaded. The source is read to its end and not closed.
     *
     * @param profile the device profile
     * @param metadata the metadata of the cryptainer, or null for none
     * @param options the options
     * @param source the payload
     * @param directory the directory of the files
     * @param basename the basename of the files, whose cryptainer suffix is replaced by that of the format
     * @param offloaded whether the payload ciphertext goes into a payload file rather than inside the document
     * @return the cryptainer file, and the payload file when offloaded: the same path followed by {@code .payload}
     * @throws IOException when an output file exists, a {@code java.nio.file.FileAlreadyExistsException} (except on
     *     Android 7, see the class documentation) thrown before anything is encrypted, leaving that file unchanged;
     *     or when the source or a file fails; the files created are then deleted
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
            boolean offloaded)
            throws FlightboxException, IOException {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(directory, "directory");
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

    private static void refuseExisting(File file) throws IOException {
        if (file.exists()) {
            throw fileExistsError(file);
        }
    }

    private static void createExclusively(File file) throws IOException {
        if (!file.createNewFile()) {
            throw fileExistsError(file);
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
