// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Objects;

/**
 * The cryptainer document of a finished encryptor, immutable. It holds no native object and needs no closing; the
 * document is public data, like the device profile and the payload ciphertext.
 *
 * <p>For a flightbox file encryptor, the document is the tail of the file, already written to its output: a WA-CBOR
 * document, whose cryptainer suffix is {@code .flightbox}.
 */
public final class FinishedCryptainer {
    private final byte[] document;
    private final DocumentFormat documentFormat;
    private final boolean flightboxFile;

    FinishedCryptainer(byte[] document, DocumentFormat documentFormat, boolean flightboxFile) {
        this.document = document;
        this.documentFormat = documentFormat;
        this.flightboxFile = flightboxFile;
    }

    /**
     * The cryptainer document.
     *
     * @return a new array holding the document
     */
    public byte[] toByteArray() {
        return document.clone();
    }

    /**
     * Write the cryptainer document to a stream, which is neither flushed nor closed.
     *
     * @param output the stream
     * @throws IOException thrown by the stream
     */
    public void writeTo(OutputStream output) throws IOException {
        Objects.requireNonNull(output, "output");
        output.write(document);
    }

    /**
     * The size of the document.
     *
     * @return the size in bytes
     */
    public int getDocumentLength() {
        return document.length;
    }

    /**
     * The document format.
     *
     * @return the format
     */
    public DocumentFormat getDocumentFormat() {
        return documentFormat;
    }

    /**
     * The suffix of the cryptainer file.
     *
     * @return {@code .crypt.json} or {@code .crypt.cbor}, or {@link CryptainerEncryptor#FLIGHTBOX_FILE_SUFFIX} for the
     *     tail of a flightbox file
     */
    public String getCryptainerSuffix() {
        return flightboxFile ? CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX : documentFormat.getCryptainerSuffix();
    }
}
