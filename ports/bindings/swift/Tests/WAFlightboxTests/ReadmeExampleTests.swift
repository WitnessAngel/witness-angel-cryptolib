// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
import WAFlightbox

// The examples of README.md, without their import lines, which a test compares with the README

// README example start
func encryptRecording(profileBytes: Data, chunks: [Data], payloadFile: FileHandle,
                      cryptainerFile: FileHandle) throws {
    let profile = try DeviceProfile(cbor: profileBytes)
    let encryptor = try CryptainerEncryptor(
        offloaded: profile,
        metadata: ["device_id": "fb-07", "sequence": 42, "session": .uuid(UUID())],
        options: EncryptorOptions(documentFormat: .cbor),
        payloadFileHandle: payloadFile
    )
    defer { encryptor.close() }
    for chunk in chunks {
        try encryptor.encrypt(chunk: chunk)
    }
    try encryptor.finalizeCryptainer().write(to: cryptainerFile)
}
// README example end

// README flightbox example start
func recordFlightboxFile(profileBytes: Data, chunks: [Data], directory: URL) throws -> URL {
    let profile = try DeviceProfile(cbor: profileBytes)
    var remainingChunks = chunks.makeIterator()
    let files = try CryptainerFiles.encryptToFiles(
        profile: profile,
        metadata: ["device_id": "fb-07"],
        layout: .flightboxFile,  // WA-CBOR documents
        directory: directory,
        basename: "recording"
    ) {
        remainingChunks.next()
    }
    return files.cryptainerFile  // .../recording.flightbox
}
// README flightbox example end

extension WAFlightboxTests {
    @Suite struct ReadmeExampleTests {
        static func linesBetween(_ text: String, start: String, end: String) -> [String] {
            let lines = text.components(separatedBy: "\n")
            guard let startIndex = lines.firstIndex(where: { $0.hasPrefix(start) }),
                  let endIndex = lines[(startIndex + 1)...].firstIndex(where: { $0.hasPrefix(end) })
            else {
                return []
            }
            return Array(lines[(startIndex + 1)..<endIndex])
        }

        @Test(arguments: [("## Usage", "README example"), ("### Flightbox files", "README flightbox example")])
        func readmeExampleIsTheCodeOfThisFile(sectionTitle: String, marker: String) throws {
            let swiftDirectory = TestFixtures.repositoryDirectory.appendingPathComponent("ports/bindings/swift")
            let readme = try String(contentsOf: swiftDirectory.appendingPathComponent("README.md"), encoding: .utf8)
            let section = try #require(readme.components(separatedBy: "\n" + sectionTitle + "\n").dropFirst().first)
            let readmeExample = Self.linesBetween(section, start: "```swift", end: "```")
                .filter { !$0.hasPrefix("import ") }
                .drop { $0.isEmpty }
            // This file, from the repository directory (which is the copy bundled in the host application on a device)
            let thisFile = try String(
                contentsOf: swiftDirectory.appendingPathComponent("Tests/WAFlightboxTests/ReadmeExampleTests.swift"),
                encoding: .utf8)
            let testedExample = Self.linesBetween(thisFile, start: "// \(marker) start", end: "// \(marker) end")
            #expect(!testedExample.isEmpty)
            #expect(Array(readmeExample) == testedExample)
        }

        @Test func readmeExampleRuns() throws {
            let goldenCase = try #require(TestFixtures.goldenCases.first)
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payloadFile = directory.appendingPathComponent("clip.crypt.cbor.payload")
            let cryptainerFile = directory.appendingPathComponent("clip.crypt.cbor")
            for file in [payloadFile, cryptainerFile] {
                #expect(FileManager.default.createFile(atPath: file.path, contents: nil))
            }
            let payloadHandle = try FileHandle(forWritingTo: payloadFile)
            let cryptainerHandle = try FileHandle(forWritingTo: cryptainerFile)
            try encryptRecording(
                profileBytes: goldenCase.profileCbor, chunks: [Data(count: 5000), Data(), Data(count: 3)],
                payloadFile: payloadHandle, cryptainerFile: cryptainerHandle
            )
            try payloadHandle.close()
            try cryptainerHandle.close()
            #expect(try Data(contentsOf: payloadFile).count >= 5003)
            #expect((try #require(try Data(contentsOf: cryptainerFile).first)) >> 5 == 5)
        }

        @Test func readmeFlightboxExampleRuns() throws {
            let goldenCase = try #require(TestFixtures.goldenCases.first)
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let file = try recordFlightboxFile(
                profileBytes: goldenCase.profileCbor, chunks: [Data(count: 5000), Data(), Data(count: 3)],
                directory: directory
            )
            #expect(file == directory.appendingPathComponent("recording.flightbox"))
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["recording.flightbox"])
            #expect(try Data(contentsOf: file).prefix(4) == Data([0xd9, 0xd9, 0xf8, 0xda]))
        }
    }
}
