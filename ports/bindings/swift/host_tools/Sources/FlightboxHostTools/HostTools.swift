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

/// The UTF-8 bytes of a name with the letters of ASCII lowercased, and those only: the long s would pass for an "s" in a
/// comparison of characters.
private func asciiLowercasedBytes(_ name: String) -> [UInt8] {
    name.utf8.map { (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains($0) ? $0 + 32 : $0 }
}

/// `json` or `cbor`, in any case; nil for anything else.
func parseDocumentFormat(_ name: String) -> DocumentFormat? {
    let lowercasedBytes = asciiLowercasedBytes(name)
    if lowercasedBytes == Array("json".utf8) {
        return .extendedJson
    }
    return lowercasedBytes == Array("cbor".utf8) ? .cbor : nil
}

/// Whether the format is `flightbox`, in any case.
func isFlightboxFormatName(_ name: String) -> Bool {
    asciiLowercasedBytes(name) == Array("flightbox".utf8)
}

/// An output basename without its trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or `.flightbox`, in any case
/// (section 3.3 of the command-line specification), its last component (after the last `/`) being converted to
/// Unicode NFC (CLI specification section 2.5), both by `CryptainerFiles.normalizedCryptainerBasename`; the directory
/// part designates existing directories, so it is kept as given. Nil when nothing is left to name a file.
private func outputStem(_ basename: String) -> String? {
    let basenameBytes = Array(basename.utf8)
    let nameStart = basenameBytes.lastIndex(of: UInt8(ascii: "/")).map { $0 + 1 } ?? 0
    let directoryPart = String(decoding: basenameBytes[..<nameStart], as: UTF8.self)
    let stem = CryptainerFiles.normalizedCryptainerBasename(
        String(decoding: basenameBytes[nameStart...], as: UTF8.self))
    guard let lastByte = stem.utf8.last, lastByte != UInt8(ascii: "\\") else {
        return nil
    }
    return directoryPart + stem
}

/// The path of the cryptainer file of an output basename, its name in Unicode NFC (see `outputStem`): a trailing
/// `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox`, in any case, is replaced by the lowercase suffix of the
/// format. Nil when nothing is left to name the file.
func buildCryptainerPath(_ basename: String, documentFormat: DocumentFormat) -> String? {
    outputStem(basename).map { $0 + documentFormat.cryptainerSuffix }
}

/// The path of the flightbox file of an output basename, named as a cryptainer file is (see `buildCryptainerPath`);
/// nil when nothing is left to name the file.
func buildFlightboxFilePath(_ basename: String) -> String? {
    outputStem(basename).map { $0 + flightboxFileSuffix }
}

/// The temporary name of a flightbox file being written: `<flightbox file>~`.
func buildTemporaryFilePath(_ flightboxFilePath: String) -> String {
    flightboxFilePath + temporaryFileSuffix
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
