// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// A loaded device profile: immutable, usable by any number of encryptors from any thread, and not needed by the
/// encryptors created from it once they exist.
///
/// `@unchecked Sendable`: the handle is a `let`, and the native profile is immutable and safe to share between
/// threads (header `wa_flightbox_ffi.h`); it is released by `deinit` only, when no call can be using it.
public final class DeviceProfile: @unchecked Sendable {
    /// The native profile, released by `deinit`.
    let handle: OpaquePointer

    /// The limits the profile was loaded with, which also apply to the metadata of its encryptors.
    public let limits: EncryptorLimits

    /// Load a device profile from its WA-CBOR bytes (`Data`, `[UInt8]` or any contiguous bytes, read in place),
    /// with `limits`, which the native layer checks first.
    public init(cbor: some ContiguousBytes, limits: EncryptorLimits = EncryptorLimits()) throws {
        let nativeLimits = try limits.nativeLimits()
        var handle: OpaquePointer?
        let (status, location) = cbor.withUnsafeBytes { bytes in
            withErrorLocationBuffer { locationBuffer, locationCapacity in
                wa_ffi_profile_load(
                    bytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    bytes.count,
                    nativeLimits,
                    &handle,
                    locationBuffer,
                    locationCapacity
                )
            }
        }
        guard status == WA_FFI_STATUS_OK else {
            throw FlightboxError(nativeStatus: status, location: location)
        }
        guard let handle else {
            throw FlightboxError(status: .internalError)
        }
        self.handle = handle
        self.limits = limits
    }

    deinit {
        wa_ffi_profile_release(handle)
    }
}
