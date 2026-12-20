// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
import WAFlightbox

@testable import FlightboxHostTools

/// The naming and parsing rules shared with the C, Rust and Java tools, as their own unit tests check them, and what
/// the interoperability suite does not reach. The suite checks the tool itself.
struct HostToolsTests {
    @Test(arguments: DocumentFormat.allCases)
    func cryptainerPathsFollowTheNamingOfTheSpecification(format: DocumentFormat) {
        for (basename, stem) in [
            ("clip.mp4", "clip.mp4"),
            ("Clip.CRYPT", "Clip"),
            ("dir/clip.crypt.json", "dir/clip"),
            ("clip.Crypt.CBOR", "clip"),
            ("clip.crypt.crypt", "clip.crypt"),
            ("clip.json", "clip.json"),
        ] {
            #expect(buildCryptainerPath(basename, documentFormat: format) == stem + format.cryptainerSuffix)
        }
        for basename in ["", ".crypt", "dir/", "dir\\", "dir/.crypt.cbor"] {
            #expect(buildCryptainerPath(basename, documentFormat: format) == nil)
        }
        #expect(buildPayloadPath("clip.crypt.cbor") == "clip.crypt.cbor.payload")
    }

    @Test func formatsAndNumbersAreParsedAsTheOtherToolsDo() {
        #expect(parseDocumentFormat("JSON") == .extendedJson)
        #expect(parseDocumentFormat("cbor") == .cbor)
        for invalid in ["yaml", "json ", "", "jſon"] {
            #expect(parseDocumentFormat(invalid) == nil)
        }
        #expect(parseChunkSize("1") == 1)
        #expect(parseChunkSize("007") == 7)
        #expect(parseChunkSize("1073741824") == 1 << 30)
        for invalid in ["0", "1073741825", "99999999999999999999999", "-1", "+5", " 5", "5 ", "0x10", "", "٣"] {
            #expect(parseChunkSize(invalid) == nil)
        }
    }

    @Test func aDashFollowedByACombiningMarkIsAnOption() {
        #expect(parseCommandLine(["-\u{301}", "-p", "p"]) == .usageError("unknown option -\u{301}"))
        #expect(parseCommandLine(["-p", "p", "in"]) == .arguments(.init(inputPath: "in", profilePath: "p")))
    }

    @Test func argumentsThatAreNotValidUnicodeAreRefused() {
        func validated(_ arguments: [[UInt8]]) -> [String]? {
            var pointers = arguments.map { bytes in
                (bytes + [0]).withUnsafeBufferPointer { buffer in
                    buffer.withMemoryRebound(to: CChar.self) { strdup($0.baseAddress!) }
                }
            }
            defer { pointers.forEach { free($0) } }
            return validatedArguments(count: pointers.count, pointers: &pointers)
        }
        #expect(validated([[0xff], Array("é".utf8)]) == ["é"])  // The program name is not looked at
        #expect(validated([[0x61], [0x62, 0xff]]) == nil)
        #expect(validated([[0x61]]) == [])
        #expect(validated([]) == [])
    }

    @Test func namesAreKeptByteForByte() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        for name in ["de\u{301}compose\u{301}", "compos\u{e9}"] {
            let path = directory.path + "/" + name
            closeQuietly(try #require(createNewFile(path)))
            #expect(createNewFile(path) == nil)
            let backupPath = try #require(moveFileAside(path))
            #expect(!fileExists(path))
            let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
            #expect(names.map { Array($0.utf8) } == [Array((name + ".old-000").utf8)])
            #expect(deleteFile(backupPath))
        }
    }

    @Test func theDriverIdentifiesItsBuild() throws {
        let information = try #require(
            try JSONSerialization.jsonObject(with: Data(driverBuildInformation().utf8)) as? [String: Any]
        )
        #expect(information["implementation"] as? String == "swift")
        #expect(information["version"] as? String == FlightboxLibrary.version)
        let nativeLibraryVersion = information["native_library_version"] as? String
        #expect(nativeLibraryVersion == FlightboxLibrary.buildInformation.nativeLibraryVersion)
        #expect(nativeLibraryVersion?.isEmpty == false)
        #expect(information["backend"] as? String == "RUSTCRYPTO")
        #expect(information["document_formats"] as? [String] == ["json", "cbor"])
        // The tools are linked with the test-support native library
        #expect(information["test_support"] as? Bool == true)
        #expect(information["subcommands"] as? [String] == ["build-info"])
        #expect(information["status"] as? String == "WA_STATUS_OK")
        #expect(runTestDriverCommandLine(["load-profile"]) == 2)
        #expect(runTestDriverCommandLine([]) == 2)
    }
}
