// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation

// The test driver of the interoperability suite (ports/reimplementations/c-language/tests/interop), reduced to the
// subcommand by which the suite identifies a build (design D4): the tests needing another one are skipped.

private let testDriverUsage = """
    Usage: wa_flightbox_test_driver SUBCOMMAND

    Subcommands:
      build-info   print the implementation, crypto backend, document formats and subcommands of this build, in JSON

    """

private struct NativeBuildInformation: Decodable {
    let backend: String
    let document_formats: [String]
}

private struct DriverBuildInformation: Encodable {
    let implementation = "swift"
    let backend: String
    let document_formats: [String]
    let subcommands = ["build-info"]
    let status = "WA_STATUS_OK"
}

/// The JSON object printed by `build-info`.
func driverBuildInformation() throws -> String {
    let nativeJson = Data(String(cString: wa_ffi_build_information()).utf8)
    let native = try JSONDecoder().decode(NativeBuildInformation.self, from: nativeJson)
    let information = DriverBuildInformation(backend: native.backend, document_formats: native.document_formats)
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    return String(decoding: try encoder.encode(information), as: UTF8.self)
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
