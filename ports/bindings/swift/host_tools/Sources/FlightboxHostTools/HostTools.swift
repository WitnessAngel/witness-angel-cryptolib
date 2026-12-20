// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation
import WAFlightbox

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// What the two host tools share, after the Rust tools (wa_flightbox_host_tools/src/lib.rs).

let exitSuccess: Int32 = 0
let exitFailure: Int32 = 1
let exitUsageError: Int32 = 2

/// Print a line on the standard output; whether it was written.
@discardableResult
func printOutput(_ line: String, terminator: String = "\n") -> Bool {
    var text = line + terminator
    return text.withUTF8 { writeFully(STDOUT_FILENO, UnsafeRawBufferPointer($0)) }
}

/// Print a line on the standard error.
func printError(_ line: String, terminator: String = "\n") {
    var text = line + terminator
    _ = text.withUTF8 { writeFully(STDERR_FILENO, UnsafeRawBufferPointer($0)) }
}

/// The command line arguments after the program name, nil if one of them is not valid UTF-8: `CommandLine.arguments`
/// repairs them, which would lead to another file.
public func commandLineArguments() -> [String]? {
    validatedArguments(count: Int(CommandLine.argc), pointers: CommandLine.unsafeArgv)
}

func validatedArguments(count: Int, pointers: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> [String]? {
    var arguments: [String] = []
    for pointer in UnsafeBufferPointer(start: pointers, count: count).dropFirst() {
        guard let pointer, let argument = String(validatingCString: pointer) else { return nil }
        arguments.append(argument)
    }
    return arguments
}

/// `json` or `cbor`, in any case; nil for anything else.
func parseDocumentFormat(_ name: String) -> DocumentFormat? {
    // Letters of ASCII only: the long s would pass for an "s" in a comparison of characters
    let lowercasedBytes = name.utf8.map { (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains($0) ? $0 + 32 : $0 }
    if lowercasedBytes == Array("json".utf8) {
        return .extendedJson
    }
    return lowercasedBytes == Array("cbor".utf8) ? .cbor : nil
}

/// The path of the cryptainer file of an output basename: a trailing `.crypt`, `.crypt.json` or `.crypt.cbor`, in any
/// case, is replaced by the lowercase suffix of the format. Nil when nothing is left to name the file.
func buildCryptainerPath(_ basename: String, documentFormat: DocumentFormat) -> String? {
    let stem = CryptainerFiles.normalizedCryptainerBasename(basename)
    guard let lastByte = stem.utf8.last, lastByte != UInt8(ascii: "/"), lastByte != UInt8(ascii: "\\") else {
        return nil
    }
    return stem + documentFormat.cryptainerSuffix
}

/// The path of the offloaded payload file of a cryptainer file.
func buildPayloadPath(_ cryptainerPath: String) -> String {
    cryptainerPath + offloadedPayloadSuffix
}

/// Decode metadata as the creation of an encryptor does first, with the default limits, creating nothing: the status
/// of the failure, nil when the metadata is decoded. A status of the creation does not tell which step failed (design
/// D2).
func metadataDecodingFailure(profileBytes: Data, metadataBytes: Data) -> FlightboxStatus? {
    // A native profile of its own, the one of a DeviceProfile being internal to WAFlightbox
    var profile: OpaquePointer?
    var status = profileBytes.withUnsafeBytes { bytes in
        wa_ffi_profile_load(
            bytes.baseAddress?.assumingMemoryBound(to: UInt8.self), bytes.count, wa_ffi_default_encryptor_limits(),
            &profile, nil, 0
        )
    }
    defer { wa_ffi_profile_release(profile) }
    if status == WA_FFI_STATUS_OK {
        status = metadataBytes.withUnsafeBytes { bytes in
            wa_ffi_test_check_metadata_decoding(
                profile, bytes.baseAddress?.assumingMemoryBound(to: UInt8.self), bytes.count
            )
        }
    }
    return status == WA_FFI_STATUS_OK ? nil : FlightboxStatus(rawValue: status) ?? .internalError
}
