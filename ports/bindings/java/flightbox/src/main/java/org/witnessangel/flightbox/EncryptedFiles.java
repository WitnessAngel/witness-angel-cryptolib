// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.File;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/** The files written by {@link CryptainerFiles#encryptToFiles}, immutable. */
public final class EncryptedFiles {
    private final File cryptainerFile;
    private final @Nullable File payloadFile;

    EncryptedFiles(File cryptainerFile, @Nullable File payloadFile) {
        this.cryptainerFile = cryptainerFile;
        this.payloadFile = payloadFile;
    }

    /**
     * The cryptainer file.
     *
     * @return the file, in the directory given to {@link CryptainerFiles#encryptToFiles}
     */
    public File getCryptainerFile() {
        return cryptainerFile;
    }

    /**
     * The payload file of an offloaded cryptainer: the path of the cryptainer file followed by {@link
     * CryptainerEncryptor#OFFLOADED_PAYLOAD_SUFFIX}.
     *
     * @return the file, or null for an inline cryptainer, whose payload ciphertext is inside the document
     */
    public @Nullable File getPayloadFile() {
        return payloadFile;
    }

    @Override
    public boolean equals(@Nullable Object other) {
        if (!(other instanceof EncryptedFiles)) {
            return false;
        }
        EncryptedFiles files = (EncryptedFiles) other;
        return cryptainerFile.equals(files.cryptainerFile) && Objects.equals(payloadFile, files.payloadFile);
    }

    @Override
    public int hashCode() {
        return Objects.hash(cryptainerFile, payloadFile);
    }

    @Override
    public String toString() {
        return "EncryptedFiles{cryptainerFile=" + cryptainerFile + ", payloadFile=" + payloadFile + "}";
    }
}
