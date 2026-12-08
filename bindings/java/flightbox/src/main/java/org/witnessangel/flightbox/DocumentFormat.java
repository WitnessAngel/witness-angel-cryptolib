// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/** The document format of a cryptainer. */
public enum DocumentFormat {
    /** Extended JSON, in files ending with {@code .crypt.json}. */
    EXTENDED_JSON(1, ".crypt.json"),
    /** WA-CBOR, in files ending with {@code .crypt.cbor}. */
    CBOR(2, ".crypt.cbor");

    private final int code;
    private final String cryptainerSuffix;

    DocumentFormat(int code, String cryptainerSuffix) {
        this.code = code;
        this.cryptainerSuffix = cryptainerSuffix;
    }

    /**
     * The suffix of cryptainer files of this format.
     *
     * @return {@code .crypt.json} or {@code .crypt.cbor}
     */
    public String getCryptainerSuffix() {
        return cryptainerSuffix;
    }

    /** The format code of the native layer, that of the C header. */
    int getCode() {
        return code;
    }
}
