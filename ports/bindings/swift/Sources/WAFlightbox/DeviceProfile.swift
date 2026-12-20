// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// A loaded device profile: immutable, usable by any number of encryptors from any thread, and not needed by the
/// encryptors created from it once they exist.
///
/// `close()` releases the native profile early; `deinit` does it otherwise. Creating an encryptor from a closed
/// profile throws the wrong-state error.
///
/// `@unchecked Sendable`: the native profile is immutable and safe to share between threads (header
/// `wa_flightbox_ffi.h`). Its handle, the closed flag and the count of the native calls using it are read and written
/// under `lock`, which is not held during these calls, so that encryptors are still created in parallel; the native
/// profile is released when it is closed and no call is using it, or by `deinit`, when no call can be using it.
public final class DeviceProfile: @unchecked Sendable {
    private let lock = NSLock()
    /// The native profile, nil once released.
    private var nativeProfile: OpaquePointer?
    private var isClosed = false
    /// The number of native calls using the native profile.
    private var activeUseCount = 0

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
        self.nativeProfile = handle
        self.limits = limits
    }

    deinit {
        // No other reference exists, hence no call in progress
        wa_ffi_profile_release(nativeProfile)
    }

    /// Release the native profile; the encryptors created from it are not affected, and later creations throw the
    /// wrong-state error. A creation in progress on another thread completes first. Closing twice does nothing
    /// more.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        isClosed = true
        releaseNativeProfileIfUnused()
    }

    /// Run `body` with the native profile, which is not released before `body` returns, or throw the wrong-state
    /// error when the profile is closed.
    func withNativeProfile<Result>(_ body: (OpaquePointer) throws -> Result) throws -> Result {
        let handle = try beginNativeUse()
        defer { endNativeUse() }
        return try body(handle)
    }

    private func beginNativeUse() throws -> OpaquePointer {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, let nativeProfile else {
            throw FlightboxError(status: .wrongState)
        }
        activeUseCount += 1
        return nativeProfile
    }

    private func endNativeUse() {
        lock.lock()
        defer { lock.unlock() }
        activeUseCount -= 1
        releaseNativeProfileIfUnused()
    }

    /// Release the native profile when the profile is closed and no native call uses it. Called under the lock.
    private func releaseNativeProfileIfUnused() {
        guard isClosed, activeUseCount == 0, let nativeProfile else { return }
        wa_ffi_profile_release(nativeProfile)
        self.nativeProfile = nil
    }
}
