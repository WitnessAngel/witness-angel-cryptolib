// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Must NOT compile (Java spec, "Null-safe Kotlin call sites"): a nullable value passed where the wrapper, null-marked
// with JSpecify, requires a non-null one. Kotlin 2.1 and later report it as an argument type mismatch, an error.

import org.witnessangel.flightbox.DeviceProfile

fun loadProfile(profileCbor: ByteArray?): DeviceProfile = DeviceProfile.load(profileCbor)
