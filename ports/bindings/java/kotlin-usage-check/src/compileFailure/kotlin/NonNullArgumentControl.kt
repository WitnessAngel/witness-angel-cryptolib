// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The control of NullableArgumentRefused.kt: the same calls with non-null values, which must compile with warnings
// as errors, so that the failure of the other file can only come from the nullable argument

import org.witnessangel.flightbox.CryptainerMetadata
import org.witnessangel.flightbox.DeviceProfile

fun loadProfile(profileCbor: ByteArray): DeviceProfile = DeviceProfile.load(profileCbor)

// A nullable parameter of the wrapper accepts null
fun noMetadata(): CryptainerMetadata? = null

fun metadataOf(waCbor: ByteArray): CryptainerMetadata = CryptainerMetadata.fromWaCbor(waCbor)
