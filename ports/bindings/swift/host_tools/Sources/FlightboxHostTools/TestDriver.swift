// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import WAFlightbox

// The test driver of the interoperability suite (ports/reimplementations/c-language/tests/interop), reduced to the
// subcommand by which the suite identifies a build (design D4): the tests needing another one are skipped.

private let testDriverUsage = """
    Usage: wa_flightbox_test_driver SUBCOMMAND

    Subcommands:
      build-info   print the build information of the library (implementation, version, native library version,
                   crypto backend, document formats, test support) and the subcommands of this driver, in JSON

    """

/// The fields of `FlightboxLibrary.buildInformation` under the keys of every flightbox implementation, plus the
/// subcommands of the driver and its status, which the interoperability suite reads.
private struct DriverBuildInformation: Encodable {
    let implementation: String
    let version: String
    let native_library_version: String
    let backend: String
    let document_formats: [String]
    let test_support: Bool
    let subcommands = ["build-info"]
    let status = "WA_STATUS_OK"

    init(_ information: BuildInformation) {
        implementation = information.implementation
        version = information.version
        native_library_version = information.nativeLibraryVersion
        backend = information.backend
        document_formats = information.documentFormats.map { $0 == .cbor ? "cbor" : "json" }
        test_support = information.testSupport
    }
}

/// The JSON object printed by `build-info`.
func driverBuildInformation() throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    let json = try encoder.encode(DriverBuildInformation(FlightboxLibrary.buildInformation))
    return String(decoding: json, as: UTF8.self)
}

/// Run `wa_flightbox_test_driver`: its exit status. Nil arguments are ones that are not valid UTF-8.
public func runTestDriverCommandLine(_ arguments: [String]?) -> Int32 {
    guard arguments == ["build-info"] else {
        printError(testDriverUsage, terminator: "")
        return exitUsageError
    }
    do {
        let information = try driverBuildInformation()
        // A standard output that cannot be written gives exit 1 without a line, as in the drivers of the other ports
        return printOutput(information) ? exitSuccess : exitFailure
    } catch {
        printError("Error: cannot read the build information: \(error)")
        return exitFailure
    }
}
