// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

/// The build information of the Swift layer and of the native library it is linked with, given by
/// `FlightboxLibrary.buildInformation`. Its fields are those of the build information of every flightbox
/// implementation (`implementation`, `version`, `backend`, `document_formats`, `test_support`), plus the version of
/// the native library.
public struct BuildInformation: Sendable, Equatable {
    /// The implementation, `swift`.
    public let implementation: String
    /// The version of the Swift layer, `FlightboxLibrary.version`.
    public let version: String
    /// The version of the native library, that of the Rust flightbox library it is built from, such as `0.1.0`.
    public let nativeLibraryVersion: String
    /// The crypto backend of the native library, `RUSTCRYPTO`.
    public let backend: String
    /// The document formats of the build, Extended JSON then WA-CBOR.
    public let documentFormats: [DocumentFormat]
    /// Whether the native library is a test-support build, with deterministic entry points for tests; false for the
    /// release libraries that apps link.
    public let testSupport: Bool
}

/// The version and the build information of the library.
public enum FlightboxLibrary {
    /// The version of the Swift layer, bumped by hand: a unit test checks that `README.md` states the same.
    public static let version = "0.1.0"

    /// The build information, read once from the static JSON object of the native library
    /// (`wa_ffi_build_information`). A field missing from it, which the native library never omits, is left empty
    /// (false for `testSupport`).
    public static let buildInformation: BuildInformation = {
        let json = Data(stringOfNativeLibrary(wa_ffi_build_information()).utf8)
        let fields = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] ?? [:]
        let documentFormatNames = fields["document_formats"] as? [String] ?? []
        return BuildInformation(
            implementation: "swift",
            version: version,
            nativeLibraryVersion: fields["native_library_version"] as? String ?? "",
            backend: fields["backend"] as? String ?? "",
            documentFormats: documentFormatNames.compactMap(documentFormat(named:)),
            testSupport: fields["test_support"] as? Bool ?? false
        )
    }()

    /// The document format of a name of the build information, `json` or `cbor`.
    private static func documentFormat(named name: String) -> DocumentFormat? {
        switch name {
        case "json": .extendedJson
        case "cbor": .cbor
        default: nil
        }
    }
}
