// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package org.witnessangel.flightbox;

/** The files written by {@link CryptainerFiles#encryptToFiles}: their layout. */
public enum CryptainerLayout {
    /** A cryptainer file holding the payload ciphertext: {@code <basename>.crypt.json} or {@code .crypt.cbor}. */
    INLINE,

    /**
     * A cryptainer file and its payload file, holding the payload ciphertext: {@code <basename>.crypt.cbor} and {@code
     * <basename>.crypt.cbor.payload}, or the same in Extended JSON.
     */
    OFFLOADED,

    /**
     * A single flightbox file, {@code <basename>.flightbox}, written under the temporary name {@code
     * <basename>.flightbox~} and renamed once finished (section 5.1 of the flightbox file format specification). Its
     * documents are WA-CBOR, whatever the document format of the options.
     */
    FLIGHTBOX_FILE
}
