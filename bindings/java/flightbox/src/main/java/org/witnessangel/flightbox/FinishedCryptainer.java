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
 */
public final class FinishedCryptainer {
    private final byte[] document;
    private final DocumentFormat documentFormat;

    FinishedCryptainer(byte[] document, DocumentFormat documentFormat) {
        this.document = document;
        this.documentFormat = documentFormat;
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
     * @return {@code .crypt.json} or {@code .crypt.cbor}
     */
    public String getCryptainerSuffix() {
        return documentFormat.getCryptainerSuffix();
    }
}
