// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// The error categories of the native layer, with the values of `wa_status_t` of the C library (section 5.5 of the
/// encryptor specification). A test compares each value, name and description with the native ones.
public enum FlightboxStatus: Int32, Sendable, CaseIterable {
    case invalidArgument = 1
    case unsupportedFormat = 2
    case decodingError = 3
    case invalidProfile = 4
    case unsupportedType = 5
    case unsupportedFeature = 6
    case unsupportedSignature = 7
    case unsupportedAlgorithm = 8
    case missingPublicKey = 9
    case keyConstraintViolation = 10
    case nestingTooDeep = 11
    case outOfMemory = 12
    case randomnessFailure = 13
    case cryptoBackendFailure = 14
    case sinkWriteFailure = 15
    case wrongState = 16
    case internalError = 17

    /// The status name printed by the C and Rust host tools, such as `WA_STATUS_INVALID_PROFILE`.
    public var statusName: String {
        stringOfNativeLibrary(wa_ffi_status_name(rawValue))
    }

    /// The description of the category by the Rust library.
    public var statusDescription: String {
        stringOfNativeLibrary(wa_ffi_status_description(rawValue))
    }
}

/// The only error type of the library's own failures. Errors thrown by a caller's file handle, closure or payload
/// source are propagated unchanged instead, except those of the destination of a flightbox file encryptor, which are
/// the sink write failure error with the caller's error as `underlyingError`.
public struct FlightboxError: Error, LocalizedError, CustomStringConvertible, Sendable, Equatable {
    /// The error category.
    public let status: FlightboxStatus
    /// The location of the faulty item in the device profile or the metadata, empty when there is none.
    public let location: String
    /// The error thrown by the destination of a flightbox file encryptor (its file handle, or its write or commit
    /// closure), which this sink write failure error reports; nil for every other error. Errors are equal when their
    /// status and location are, whatever their underlying errors.
    public let underlyingError: (any Error)?

    public init(status: FlightboxStatus, location: String = "", underlyingError: (any Error)? = nil) {
        self.status = status
        self.location = location
        self.underlyingError = underlyingError
    }

    public static func == (left: FlightboxError, right: FlightboxError) -> Bool {
        left.status == right.status && left.location == right.location
    }

    /// The error of a native status that is not success; an unknown value gives the internal error.
    init(nativeStatus: Int32, location: String = "") {
        self.init(status: FlightboxStatus(rawValue: nativeStatus) ?? .internalError, location: location)
    }

    /// The status name, such as `WA_STATUS_INVALID_PROFILE`.
    public var statusName: String { status.statusName }

    /// The description of the status by the Rust library.
    public var statusDescription: String { status.statusDescription }

    /// The same text as `description`.
    public var errorDescription: String? { description }

    /// The text of the error, in the layout of every flightbox implementation, `WA_STATUS_<NAME>: <description>`
    /// followed by ` (at <location>)` when there is a location, such as
    /// `WA_STATUS_UNSUPPORTED_FORMAT: <description> (at device_profile_format)`. The `: <detail>` part of that layout
    /// never appears: errors of a caller's closure, file handle or payload source are propagated unchanged instead
    /// of being wrapped, and the one wrapped by a flightbox file encryptor is given by `underlyingError` only.
    public var description: String {
        let text = "\(statusName): \(statusDescription)"
        return location.isEmpty ? text : "\(text) (at \(location))"
    }
}

/// A static NUL-terminated string of the native library, empty for a null pointer.
func stringOfNativeLibrary(_ pointer: UnsafePointer<CChar>?) -> String {
    guard let pointer else { return "" }
    return String(cString: pointer)
}

/// The capacity of the error location buffers given to the native layer, which truncates longer locations.
let errorLocationCapacity = 4096

/// Run `body` with a zeroed error location buffer of `errorLocationCapacity` bytes, and return its result with the
/// NUL-terminated location that the native layer wrote into it.
func withErrorLocationBuffer<Result>(
    _ body: (UnsafeMutablePointer<CChar>, Int) -> Result
) -> (result: Result, location: String) {
    let buffer = UnsafeMutablePointer<CChar>.allocate(capacity: errorLocationCapacity)
    buffer.initialize(repeating: 0, count: errorLocationCapacity)
    defer {
        buffer.deinitialize(count: errorLocationCapacity)
        buffer.deallocate()
    }
    let result = body(buffer, errorLocationCapacity)
    // The native layer terminates what it writes; the last byte stays a terminator whatever happens
    buffer[errorLocationCapacity - 1] = 0
    return (result, String(cString: buffer))
}
