// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * Creation of Witness Angel cryptainers on Android and desktop JVMs, through the native library of the Rust flightbox
 * encryptor.
 *
 * <p>A {@link org.witnessangel.flightbox.DeviceProfile} is loaded from the WA-CBOR bytes of a device profile; a
 * {@link org.witnessangel.flightbox.CryptainerEncryptor} created from it encrypts a payload chunk by chunk, writing
 * an offloaded payload ciphertext to a caller's stream, or a whole flightbox file to a {@link
 * org.witnessangel.flightbox.FlightboxFileOutput}, and {@link
 * org.witnessangel.flightbox.CryptainerEncryptor#finalizeCryptainer()} gives the {@link
 * org.witnessangel.flightbox.FinishedCryptainer} document. {@link org.witnessangel.flightbox.CryptainerFiles} writes
 * them into files, in one of the layouts of {@link org.witnessangel.flightbox.CryptainerLayout}. Every error of the native layer is a {@link org.witnessangel.flightbox.FlightboxException}.
 *
 * <p>Every type of this package is null-marked: parameters and return values are non-null unless annotated
 * {@code @Nullable}.
 */
@NullMarked
package org.witnessangel.flightbox;

import org.jspecify.annotations.NullMarked;
