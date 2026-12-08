// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The options of an encryptor, immutable: each {@code withX} method returns a new value. The native layer checks
 * them at creation, and refuses a slice size outside its range with the invalid-argument status.
 */
public final class EncryptorOptions {
    private static final EncryptorOptions DEFAULTS = new EncryptorOptions(DocumentFormat.EXTENDED_JSON, 4096);

    private final DocumentFormat documentFormat;
    private final int payloadProcessingSliceSize;

    private EncryptorOptions(DocumentFormat documentFormat, int payloadProcessingSliceSize) {
        this.documentFormat = documentFormat;
        this.payloadProcessingSliceSize = payloadProcessingSliceSize;
    }

    /**
     * The defaults of the native layer.
     *
     * @return Extended JSON documents, the payload processed in slices of 4096 bytes
     */
    public static EncryptorOptions defaults() {
        return DEFAULTS;
    }

    /**
     * The document format of the cryptainer.
     *
     * @return the format
     */
    public DocumentFormat getDocumentFormat() {
        return documentFormat;
    }

    /**
     * The size of the slices in which the payload is processed, which does not change the output.
     *
     * @return the size in bytes
     */
    public int getPayloadProcessingSliceSize() {
        return payloadProcessingSliceSize;
    }

    /**
     * A copy with another document format.
     *
     * @param format the new format
     * @return the new options
     */
    public EncryptorOptions withDocumentFormat(DocumentFormat format) {
        return new EncryptorOptions(Objects.requireNonNull(format, "format"), payloadProcessingSliceSize);
    }

    /**
     * A copy with another payload processing slice size.
     *
     * @param size the new size in bytes
     * @return the new options
     */
    public EncryptorOptions withPayloadProcessingSliceSize(int size) {
        return new EncryptorOptions(documentFormat, size);
    }

    @Override
    public boolean equals(@Nullable Object other) {
        if (!(other instanceof EncryptorOptions)) {
            return false;
        }
        EncryptorOptions options = (EncryptorOptions) other;
        return documentFormat == options.documentFormat
                && payloadProcessingSliceSize == options.payloadProcessingSliceSize;
    }

    @Override
    public int hashCode() {
        return documentFormat.hashCode() * 31 + payloadProcessingSliceSize;
    }

    @Override
    public String toString() {
        return "EncryptorOptions(documentFormat=" + documentFormat + ", payloadProcessingSliceSize="
                + payloadProcessingSliceSize + ")";
    }
}
