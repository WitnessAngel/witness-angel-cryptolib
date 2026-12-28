// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
@testable import WAFlightbox

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

private struct SourceFailure: Error, Equatable {}

extension WAFlightboxTests {
    @Suite struct CryptainerFilesTests {
        @Test func basenamesLoseTheirCryptainerSuffixInAnyLetterCase() {
            let cases = [
                ("IMG_0001.MOV", "IMG_0001.MOV"),
                ("Clip.CRYPT", "Clip"),
                ("clip.crypt", "clip"),
                ("clip.Crypt.Json", "clip"),
                ("clip.crypt.CBOR", "clip"),
                ("clip.crypt.json.crypt", "clip.crypt.json"),
                ("Clip.FlightBox", "Clip"),
                ("clip.flightbox.crypt", "clip.flightbox"),
                ("clip.flightbox~", "clip.flightbox~"),
                ("clip.crypt.xml", "clip.crypt.xml"),
                ("clip.json", "clip.json"),
                ("clipcrypt", "clipcrypt"),
                ("\u{e9}t\u{e9}.CRYPT.json", "\u{e9}t\u{e9}"),
                ("\u{130}.crypt", "\u{130}"),
                (".crypt", ""),
                ("", ""),
            ]
            for (basename, expected) in cases {
                #expect(CryptainerFiles.normalizedCryptainerBasename(basename) == expected, "\(basename)")
            }
        }

        /// "Caf\u{e9}" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD). Swift compares strings by
        /// canonical equivalence, so names are compared as UTF-8 bytes.
        static let nfcCafe = "Caf\u{e9}"
        static let nfdCafe = "Cafe\u{301}"

        @Test func basenamesAreConvertedToNFC() {
            let cases = [
                (Self.nfdCafe + ".CRYPT", Self.nfcCafe),
                (Self.nfcCafe, Self.nfcCafe),
                ("\u{1112}\u{1161}\u{11ab}", "\u{d55c}"), // Hangul conjoining jamo
                ("Tie\u{302}\u{301}ng Vie\u{323}\u{302}t", "Ti\u{1ebf}ng Vi\u{1ec7}t"), // Stacked marks of Vietnamese
                ("\u{fb01}le\u{b2}", "\u{fb01}le\u{b2}"), // NFC, not NFKC
            ]
            for (basename, expected) in cases {
                #expect(
                    Array(CryptainerFiles.normalizedCryptainerBasename(basename).utf8) == Array(expected.utf8), "\(basename)")
            }
        }

        /// Scenario "Swift helper called with an NFD basename": the directory, in NFD too, is used as given.
        @Test func filesGetNFCNamesInTheDirectoryGiven() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let nfdDirectory = directory.appendingPathComponent("Re\u{301}pertoire")
            #expect(nfdDirectory.path.withCString { mkdir($0, 0o700) } == 0)
            var chunks = [TestFixtures.generatedPayload(count: 1000)]
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, options: EncryptorOptions(documentFormat: .cbor), layout: .offloaded,
                directory: nfdDirectory, basename: Self.nfdCafe + ".CRYPT"
            ) {
                chunks.popLast()
            }
            let cryptainerName = Self.nfcCafe + ".crypt.cbor"
            #expect(Array(files.cryptainerFile.path.utf8) == Array((nfdDirectory.path + "/" + cryptainerName).utf8))
            #expect(Array(files.payloadFile!.path.utf8)
                == Array((nfdDirectory.path + "/" + cryptainerName + ".payload").utf8))
            // The names as the file system lists them (readdir), which FileManager could convert
            var names: [[UInt8]] = []
            let directoryStream = try #require(nfdDirectory.path.withCString { opendir($0) })
            defer { closedir(directoryStream) }
            while let entry = readdir(directoryStream) {
                let name = withUnsafeBytes(of: entry.pointee.d_name) { Array($0.prefix { $0 != 0 }) }
                if name != Array(".".utf8), name != Array("..".utf8) {
                    names.append(name)
                }
            }
            #expect(names.sorted { $0.lexicographicallyPrecedes($1) }
                == [Array(cryptainerName.utf8), Array((cryptainerName + ".payload").utf8)])
        }

        @Test func cryptainerFileNamesEndWithTheSuffixOfTheFormat() {
            let basename = CryptainerFiles.normalizedCryptainerBasename("Clip.CRYPT.JSON")
            #expect(basename == "Clip")
            #expect(CryptainerFiles.cryptainerFileName(basename: basename, format: .cbor) == "Clip.crypt.cbor")
            #expect(CryptainerFiles.cryptainerFileName(basename: "Clip.CRYPT.JSON", format: .cbor) == "Clip.crypt.cbor")
            #expect(CryptainerFiles.cryptainerFileName(basename: "Clip", format: .extendedJson) == "Clip.crypt.json")
            #expect(CryptainerFiles.cryptainerFileName(basename: "clip.crypt.json.crypt", format: .extendedJson)
                == "clip.crypt.json.crypt.json")
            #expect(CryptainerFiles.cryptainerFileName(basename: "IMG_0001.MOV", format: .cbor)
                == "IMG_0001.MOV.crypt.cbor")
        }

        @Test func offloadedFilesAreWrittenInOrderAndNamedFromTheBasename() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payload = TestFixtures.generatedPayload(count: 70001)
            let expectedCryptainer = directory.appendingPathComponent("IMG_0001.MOV.crypt.json")
            let expectedPayloadFile = directory.appendingPathComponent("IMG_0001.MOV.crypt.json.payload")
            var offset = 0
            var cryptainerSeenDuringReads = false
            var payloadFileSeenDuringReads = true
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, layout: .offloaded, directory: directory, basename: "IMG_0001.MOV"
            ) {
                cryptainerSeenDuringReads = cryptainerSeenDuringReads
                    || FileManager.default.fileExists(atPath: expectedCryptainer.path)
                payloadFileSeenDuringReads = payloadFileSeenDuringReads
                    && FileManager.default.fileExists(atPath: expectedPayloadFile.path)
                guard offset < payload.count else { return nil }
                let end = min(offset + 4099, payload.count)
                defer { offset = end }
                return payload[offset..<end]
            }
            #expect(files == EncryptedFiles(cryptainerFile: expectedCryptainer, payloadFile: expectedPayloadFile))
            #expect(!cryptainerSeenDuringReads)
            #expect(payloadFileSeenDuringReads)
            #expect(try Data(contentsOf: expectedPayloadFile).count >= payload.count)
            #expect(try Data(contentsOf: expectedCryptainer).first == UInt8(ascii: "{"))
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
                == ["IMG_0001.MOV.crypt.json", "IMG_0001.MOV.crypt.json.payload"])
        }

        @Test func inlineFilesFromAFileHandleSource() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let sourceFile = directory.appendingPathComponent("source.bin")
            try TestFixtures.generatedPayload(count: 10000).write(to: sourceFile)
            let source = try FileHandle(forReadingFrom: sourceFile)
            defer { try? source.close() }
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, metadata: ["sequence": 3], options: EncryptorOptions(documentFormat: .cbor),
                layout: .inline, directory: directory, basename: "Clip.CRYPT", source: source, readChunkSize: 3000
            )
            #expect(files.cryptainerFile.lastPathComponent == "Clip.crypt.cbor")
            #expect(files.payloadFile == nil)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
                == ["Clip.crypt.cbor", "source.bin"])
            // The source stays open
            #expect(try source.offset() == 10000)
        }

        /// Scenario "Flightbox suffix stripped by the helper": the suffix is stripped for the cryptainer formats too.
        @Test func flightboxSuffixIsStrippedForTheCryptainerFormats() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            var chunks = [TestFixtures.generatedPayload(count: 1000)]
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, options: EncryptorOptions(documentFormat: .cbor), layout: .inline,
                directory: directory, basename: "Clip.FlightBox"
            ) {
                chunks.popLast()
            }
            #expect(files.cryptainerFile.lastPathComponent == "Clip.crypt.cbor")
            #expect(files.payloadFile == nil)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["Clip.crypt.cbor"])
        }

        @Test func existingFilesAreNeverOverwritten() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let existingContent = Data("existing".utf8)
            for existingName in ["a.crypt.json", "b.crypt.json.payload"] {
                try existingContent.write(to: directory.appendingPathComponent(existingName))
            }
            var sourceWasRead = false
            for basename in ["a", "b"] {
                let error = #expect(throws: NSError.self, "\(basename)") {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, layout: .offloaded, directory: directory, basename: basename
                    ) {
                        sourceWasRead = true
                        return nil
                    }
                }
                #expect(error?.domain == NSPOSIXErrorDomain)
                #expect(error?.code == Int(EEXIST))
            }
            #expect(!sourceWasRead)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
                == ["a.crypt.json", "b.crypt.json.payload"])
            for existingName in ["a.crypt.json", "b.crypt.json.payload"] {
                #expect(try Data(contentsOf: directory.appendingPathComponent(existingName)) == existingContent)
            }
        }

        @Test func cryptainerFileAppearingDuringTheEncryptionIsNotOverwritten() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let cryptainerFile = directory.appendingPathComponent("late.crypt.cbor")
            let lateContent = Data("created by someone else".utf8)
            var chunkCount = 0
            let error = #expect(throws: NSError.self) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, options: EncryptorOptions(documentFormat: .cbor), layout: .offloaded,
                    directory: directory, basename: "late"
                ) {
                    chunkCount += 1
                    if chunkCount == 2 {
                        try lateContent.write(to: cryptainerFile)
                        return nil
                    }
                    return Data(count: 5000)
                }
            }
            #expect(error?.code == Int(EEXIST))
            // The payload file created is removed, the other file is left as it was
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["late.crypt.cbor"])
            #expect(try Data(contentsOf: cryptainerFile) == lateContent)
        }

        @Test func danglingSymbolicLinksAreNotFollowed() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let target = directory.appendingPathComponent("target-not-created")
            try FileManager.default.createSymbolicLink(
                at: directory.appendingPathComponent("link.crypt.json"), withDestinationURL: target
            )
            #expect(throws: NSError.self) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, layout: .inline, directory: directory, basename: "link"
                ) { nil }
            }
            #expect(!FileManager.default.fileExists(atPath: target.path))
        }

        @Test func failingSourceLeavesNoFile() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            for layout in CryptainerLayout.allCases {
                var chunkCount = 0
                #expect(throws: SourceFailure()) {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, layout: layout, directory: directory, basename: "clip"
                    ) {
                        chunkCount += 1
                        if chunkCount == 4 {
                            throw SourceFailure()
                        }
                        return Data(count: 10000)
                    }
                }
                #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
            }
        }

        @Test func failingEncryptorCreationLeavesNoFile() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            for layout in [CryptainerLayout.offloaded, .flightboxFile] {
                #expect(throws: FlightboxError.self) {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, metadata: ["$uuid": "0123"], layout: layout, directory: directory,
                        basename: "clip"
                    ) { nil }
                }
                #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
            }
        }

        @Test func basenamesThatAreNotFileNamesAreRefused() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let parentDirectory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: parentDirectory) }
            let directory = parentDirectory.appendingPathComponent("inner")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            // A "/" or a NUL followed by a combining mark (U+0301) is one Swift Character with it, which String
            // comparisons do not tell from the mark; NFC keeps both scalars, and the "/" is a separator in the path
            let basenames = [
                "", ".crypt", ".", "..", "sub/clip", "nul\0byte", "../clip",
                "../\u{301}clip", "sub/\u{301}clip", "nul\u{0}\u{301}byte",
            ]
            for layout in [CryptainerLayout.offloaded, .flightboxFile] {
                for basename in basenames {
                    let scalars = basename.unicodeScalars.map { String($0.value, radix: 16) }
                    let error = #expect(throws: FlightboxError.self, "\(layout) \(scalars)") {
                        try CryptainerFiles.encryptToFiles(
                            profile: profile, layout: layout, directory: directory, basename: basename
                        ) { nil }
                    }
                    #expect(error?.status == .invalidArgument)
                }
            }
            // Nothing written in the parent directory either
            #expect(try FileManager.default.contentsOfDirectory(atPath: parentDirectory.path) == ["inner"])
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, layout: .offloaded, directory: directory, basename: "clip",
                    source: FileHandle.nullDevice, readChunkSize: 0
                )
            }
            #expect(error?.status == .invalidArgument)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
        }

        /// Scenario "Combining mark elsewhere accepted": the refusal of "/" and NUL by their bytes leaves the other
        /// combining marks alone.
        @Test func combiningMarksOutsideSeparatorsAreAccepted() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            var chunks = [TestFixtures.generatedPayload(count: 1000)]
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, options: EncryptorOptions(documentFormat: .extendedJson), layout: .inline,
                directory: directory, basename: Self.nfdCafe
            ) {
                chunks.popLast()
            }
            let cryptainerName = Self.nfcCafe + ".crypt.json"
            #expect(Array(files.cryptainerFile.path.utf8) == Array((directory.path + "/" + cryptainerName).utf8))
            #expect(files.payloadFile == nil)
            // The names as the file system lists them (readdir), which FileManager could convert
            var names: [[UInt8]] = []
            let directoryStream = try #require(directory.path.withCString { opendir($0) })
            defer { closedir(directoryStream) }
            while let entry = readdir(directoryStream) {
                let name = withUnsafeBytes(of: entry.pointee.d_name) { Array($0.prefix { $0 != 0 }) }
                if name != Array(".".utf8), name != Array("..".utf8) {
                    names.append(name)
                }
            }
            #expect(names == [Array(cryptainerName.utf8)])
        }

        @Test func missingDirectoryGivesThePosixError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            for layout in CryptainerLayout.allCases {
                let error = #expect(throws: NSError.self, "\(layout)") {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, layout: layout, directory: directory.appendingPathComponent("missing"),
                        basename: "clip"
                    ) { nil }
                }
                #expect(error?.domain == NSPOSIXErrorDomain)
                #expect(error?.code == Int(ENOENT))
            }
        }

        @Test func flightboxFileIsWrittenUnderItsTemporaryNameThenRenamed() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payload = TestFixtures.generatedPayload(count: 70001)
            let flightboxFile = directory.appendingPathComponent("IMG_0001.MOV.flightbox")
            let temporaryFile = directory.appendingPathComponent("IMG_0001.MOV.flightbox~")
            var offset = 0
            var temporaryFileSizes: [Int] = []
            var flightboxFileSeenDuringReads = false
            // The documents are WA-CBOR whatever the format of the options
            let files = try CryptainerFiles.encryptToFiles(
                profile: profile, options: EncryptorOptions(documentFormat: .extendedJson), layout: .flightboxFile,
                directory: directory, basename: "IMG_0001.MOV.FlightBox"
            ) {
                flightboxFileSeenDuringReads = flightboxFileSeenDuringReads
                    || FileManager.default.fileExists(atPath: flightboxFile.path)
                // The label and the head are written before the first read
                temporaryFileSizes.append((try? Data(contentsOf: temporaryFile))?.count ?? -1)
                guard offset < payload.count else { return nil }
                let end = min(offset + 4099, payload.count)
                defer { offset = end }
                return payload[offset..<end]
            }
            #expect(files == EncryptedFiles(cryptainerFile: flightboxFile, payloadFile: nil))
            #expect(!flightboxFileSeenDuringReads)
            #expect((temporaryFileSizes.first ?? -1) > flightboxFileLabel.count)
            #expect(temporaryFileSizes == temporaryFileSizes.sorted())
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["IMG_0001.MOV.flightbox"])
            let file = try Data(contentsOf: flightboxFile)
            #expect(file.prefix(flightboxFileLabel.count) == flightboxFileLabel)
            #expect(file.count > payload.count)
        }

        @Test func existingFlightboxFilesAndLeftoversAreRefused() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let existingContent = Data("existing".utf8)
            let existingNames = ["a.flightbox", "b.flightbox~"]
            for existingName in existingNames {
                try existingContent.write(to: directory.appendingPathComponent(existingName))
            }
            var sourceWasRead = false
            for basename in ["a", "b"] {
                let error = #expect(throws: NSError.self, "\(basename)") {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, layout: .flightboxFile, directory: directory, basename: basename
                    ) {
                        sourceWasRead = true
                        return nil
                    }
                }
                #expect(error?.domain == NSPOSIXErrorDomain)
                #expect(error?.code == Int(EEXIST))
            }
            #expect(!sourceWasRead)
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() == existingNames)
            for existingName in existingNames {
                #expect(try Data(contentsOf: directory.appendingPathComponent(existingName)) == existingContent)
            }
            // A neighbouring payload file of another layout is neither refused nor touched
            let payloadFile = directory.appendingPathComponent("c.crypt.cbor.payload")
            try existingContent.write(to: payloadFile)
            _ = try CryptainerFiles.encryptToFiles(
                profile: profile, layout: .flightboxFile, directory: directory, basename: "c.crypt.cbor"
            ) { nil }
            #expect(try Data(contentsOf: payloadFile) == existingContent)
            #expect(FileManager.default.fileExists(atPath: directory.appendingPathComponent("c.flightbox").path))
        }

        @Test func flightboxFileAppearingDuringTheRecordingIsNotReplaced() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let flightboxFile = directory.appendingPathComponent("late.flightbox")
            let lateContent = Data("created by someone else".utf8)
            var chunkCount = 0
            let error = #expect(throws: NSError.self) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, layout: .flightboxFile, directory: directory, basename: "late"
                ) {
                    chunkCount += 1
                    if chunkCount == 2 {
                        try lateContent.write(to: flightboxFile)
                        return nil
                    }
                    return Data(count: 5000)
                }
            }
            #expect(error?.domain == NSPOSIXErrorDomain)
            #expect(error?.code == Int(EEXIST))
            // The temporary file is removed, the other file is left as it was
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["late.flightbox"])
            #expect(try Data(contentsOf: flightboxFile) == lateContent)
        }

        @Test func danglingSymbolicLinksAreNotFollowedByTheFlightboxLayout() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let target = directory.appendingPathComponent("target-not-created")
            for linkName in ["final.flightbox", "temporary.flightbox~"] {
                try FileManager.default.createSymbolicLink(
                    at: directory.appendingPathComponent(linkName), withDestinationURL: target
                )
            }
            for basename in ["final", "temporary"] {
                let error = #expect(throws: NSError.self, "\(basename)") {
                    try CryptainerFiles.encryptToFiles(
                        profile: profile, layout: .flightboxFile, directory: directory, basename: basename
                    ) { nil }
                }
                #expect(error?.code == Int(EEXIST))
            }
            #expect(!FileManager.default.fileExists(atPath: target.path))
        }
    }
}
