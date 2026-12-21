// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
@testable import WAFlightbox

/// Cryptainers created with operating-system randomness, written with a manifest into $WA_BINDING_OUTPUTS_DIR for
/// ports/bindings/tests/test_binding_outputs_decryption.py, which decrypts them with wacryptolib
/// (ports/bindings/README.md).
private final class BindingOutputsWriter {
    let directory: URL
    private var entries: [[String: Any]] = []

    init(directory: URL) {
        self.directory = directory
    }

    func record(name: String, profileName: String, cryptainerName: String, offloaded: Bool, metadataName: String?,
                payload: Data) {
        entries.append([
            "name": name,
            "profile_name": profileName,
            "cryptainer": cryptainerName,
            "payload_file": offloaded ? cryptainerName + offloadedPayloadSuffix : NSNull(),
            "metadata_name": metadataName ?? NSNull(),
            "payload_sha256": Sha256.hexadecimalDigest(of: payload),
        ])
    }

    func writeManifest() throws {
        let manifest = try JSONSerialization.data(
            withJSONObject: ["outputs": entries], options: [.prettyPrinted, .sortedKeys]
        )
        try manifest.write(to: directory.appendingPathComponent("manifest.json"))
    }

    func newFileHandle(named name: String) throws -> FileHandle {
        let file = directory.appendingPathComponent(name)
        guard FileManager.default.createFile(atPath: file.path, contents: nil) else {
            throw CocoaError(.fileWriteUnknown)
        }
        return try FileHandle(forWritingTo: file)
    }
}

extension WAFlightboxTests {
    @Suite struct BindingOutputsTests {
        static let outputsDirectoryVariable = "WA_BINDING_OUTPUTS_DIR"

        static func metadataTree(named name: String?) -> MetadataValue? {
            switch name {
            case "ascii": return TestFixtures.asciiMetadataTree
            case "non_ascii": return TestFixtures.nonAsciiMetadataTree
            default: return nil
            }
        }

        @Test func sha256OfTheTestsIsCorrect() {
            #expect(Sha256.hexadecimalDigest(of: Data())
                == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            #expect(Sha256.hexadecimalDigest(of: Data("abc".utf8))
                == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            #expect(Sha256.hexadecimalDigest(of: Data("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8))
                == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
            #expect(Sha256.hexadecimalDigest(of: Data(repeating: UInt8(ascii: "a"), count: 1_000_000))
                == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
        }

        @Test(.enabled(if: ProcessInfo.processInfo.environment["WA_BINDING_OUTPUTS_DIR"]?.isEmpty == false))
        func writeOutputsForTheWacryptolibCheck() async throws {
            let path = try #require(ProcessInfo.processInfo.environment[Self.outputsDirectoryVariable])
            let directory = URL(fileURLWithPath: path, isDirectory: true)
            let fileManager = FileManager.default
            if fileManager.fileExists(atPath: directory.path) {
                let existing = try fileManager.contentsOfDirectory(atPath: directory.path)
                // A directory of something else is never emptied
                try #require(existing.isEmpty || existing.contains("manifest.json"),
                             "\(path) holds files but no manifest.json")
                try fileManager.removeItem(at: directory)
            }
            try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
            let writer = BindingOutputsWriter(directory: directory)
            let payload = TestFixtures.generatedPayload(count: 70001)

            // Every golden profile, in both formats, inline with the ascii metadata and offloaded with the
            // non-ASCII one, offloaded outputs going to a file handle in JSON and to a closure in WA-CBOR
            for goldenCase in TestFixtures.goldenProfileCases {
                let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
                for documentFormat in DocumentFormat.allCases {
                    for offloaded in [false, true] {
                        let metadataName = offloaded ? "non_ascii" : "ascii"
                        let name = "\(goldenCase.profileName)_\(documentFormat == .cbor ? "cbor" : "json")_"
                            + (offloaded ? "offloaded" : "inline")
                        let cryptainerName = name + documentFormat.cryptainerSuffix
                        let options = EncryptorOptions(documentFormat: documentFormat)
                        let metadata = Self.metadataTree(named: metadataName).map { CryptainerMetadata($0) }
                        let encryptor: CryptainerEncryptor
                        var payloadHandle: FileHandle?
                        let collector = ByteCollector()
                        if !offloaded {
                            encryptor = try CryptainerEncryptor(inline: profile, metadata: metadata, options: options)
                        } else if documentFormat == .extendedJson {
                            let handle = try writer.newFileHandle(named: cryptainerName + offloadedPayloadSuffix)
                            payloadHandle = handle
                            encryptor = try CryptainerEncryptor(
                                offloaded: profile, metadata: metadata, options: options, payloadFileHandle: handle
                            )
                        } else {
                            encryptor = try CryptainerEncryptor(
                                offloaded: profile, metadata: metadata, options: options
                            ) { collector.append($0) }
                        }
                        try encryptInChunks(encryptor, payload: payload, chunkSize: 4099)
                        let finished = try encryptor.finalizeCryptainer()
                        try payloadHandle?.close()
                        if offloaded && documentFormat == .cbor {
                            try collector.bytes.write(to: directory.appendingPathComponent(
                                cryptainerName + offloadedPayloadSuffix
                            ))
                        }
                        let cryptainerHandle = try writer.newFileHandle(named: cryptainerName)
                        try finished.write(to: cryptainerHandle)
                        try cryptainerHandle.close()
                        writer.record(name: name, profileName: goldenCase.profileName, cryptainerName: cryptainerName,
                                      offloaded: offloaded, metadataName: metadataName, payload: payload)
                    }
                }
            }

            // The spec scenario: 1 MiB offloaded into file handles, in 4096-byte Data chunks, in each format
            let singleLayerProfileName = "cbor_key_ciphertexts_01_single_layer_cbor"
            let singleLayerProfile = try TestFixtures.singleLayerProfile()
            let largePayload = TestFixtures.generatedPayload(count: 1 << 20)
            for documentFormat in DocumentFormat.allCases {
                let name = "one_mebibyte_\(documentFormat == .cbor ? "cbor" : "json")_offloaded"
                let cryptainerName = name + documentFormat.cryptainerSuffix
                let payloadHandle = try writer.newFileHandle(named: cryptainerName + offloadedPayloadSuffix)
                let encryptor = try CryptainerEncryptor(
                    offloaded: singleLayerProfile, options: EncryptorOptions(documentFormat: documentFormat),
                    payloadFileHandle: payloadHandle
                )
                try encryptInChunks(encryptor, payload: largePayload, chunkSize: 4096)
                let cryptainerHandle = try writer.newFileHandle(named: cryptainerName)
                try encryptor.finalizeCryptainer().write(to: cryptainerHandle)
                try payloadHandle.close()
                try cryptainerHandle.close()
                writer.record(name: name, profileName: singleLayerProfileName, cryptainerName: cryptainerName,
                              offloaded: true, metadataName: nil, payload: largePayload)
            }

            // An empty payload, and the one-call operation
            let emptyDocument = try CryptainerEncryptor.encryptPayloadInOneCall(
                profile: singleLayerProfile, payload: Data(), options: EncryptorOptions(documentFormat: .cbor)
            )
            try emptyDocument.write(to: directory.appendingPathComponent("empty_payload.crypt.cbor"))
            writer.record(name: "empty_payload", profileName: singleLayerProfileName,
                          cryptainerName: "empty_payload.crypt.cbor", offloaded: false, metadataName: nil, payload: Data())
            let oneCallDocument = try CryptainerEncryptor.encryptPayloadInOneCall(
                profile: singleLayerProfile, payload: payload,
                metadata: CryptainerMetadata(TestFixtures.asciiMetadataTree)
            )
            try oneCallDocument.write(to: directory.appendingPathComponent("one_call.crypt.json"))
            writer.record(name: "one_call", profileName: singleLayerProfileName, cryptainerName: "one_call.crypt.json",
                          offloaded: false, metadataName: "ascii", payload: payload)

            // An encryptor created in one task, fed from a second and finished in a third
            let collector = ByteCollector()
            let encryptor = try await Task.detached {
                try CryptainerEncryptor(
                    offloaded: singleLayerProfile, metadata: CryptainerMetadata(TestFixtures.asciiMetadataTree),
                    options: EncryptorOptions(documentFormat: .cbor)
                ) { collector.append($0) }
            }.value
            try await Task.detached { try encryptInChunks(encryptor, payload: payload, chunkSize: 1000) }.value
            let finished = try await Task.detached { try encryptor.finalizeCryptainer() }.value
            try finished.document.write(to: directory.appendingPathComponent("several_tasks.crypt.cbor"))
            try collector.bytes.write(to: directory.appendingPathComponent("several_tasks.crypt.cbor.payload"))
            writer.record(name: "several_tasks", profileName: singleLayerProfileName,
                          cryptainerName: "several_tasks.crypt.cbor", offloaded: true, metadataName: "ascii",
                          payload: payload)

            // The file helper, offloaded in Extended JSON and inline in WA-CBOR
            var offset = 0
            let offloadedFiles = try CryptainerFiles.encryptToFiles(
                profile: singleLayerProfile, metadata: CryptainerMetadata(TestFixtures.nonAsciiMetadataTree),
                layout: .offloaded, directory: directory, basename: "IMG_0001.MOV"
            ) {
                guard offset < payload.count else { return nil }
                let end = min(offset + 65536, payload.count)
                defer { offset = end }
                return payload[offset..<end]
            }
            #expect(offloadedFiles.cryptainerFile.lastPathComponent == "IMG_0001.MOV.crypt.json")
            writer.record(name: "file_helper_offloaded", profileName: singleLayerProfileName,
                          cryptainerName: "IMG_0001.MOV.crypt.json", offloaded: true, metadataName: "non_ascii",
                          payload: payload)
            let sourceFile = fileManager.temporaryDirectory.appendingPathComponent("wa_swift_source_\(UUID())")
            try payload.write(to: sourceFile)
            defer { try? fileManager.removeItem(at: sourceFile) }
            let source = try FileHandle(forReadingFrom: sourceFile)
            defer { try? source.close() }
            let inlineFiles = try CryptainerFiles.encryptToFiles(
                profile: singleLayerProfile, options: EncryptorOptions(documentFormat: .cbor), layout: .inline,
                directory: directory, basename: "Clip.CRYPT", source: source
            )
            #expect(inlineFiles.cryptainerFile.lastPathComponent == "Clip.crypt.cbor")
            writer.record(name: "file_helper_inline", profileName: singleLayerProfileName,
                          cryptainerName: "Clip.crypt.cbor", offloaded: false, metadataName: nil, payload: payload)

            // Flightbox files: every golden profile through closures, with the non-ASCII metadata; a file handle; an
            // empty payload; and the file helper, which renames its temporary file
            for goldenCase in TestFixtures.goldenProfileCases {
                let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
                let file = ByteCollector()
                let encryptor = try CryptainerEncryptor(
                    flightboxFile: profile, metadata: CryptainerMetadata(TestFixtures.nonAsciiMetadataTree),
                    write: { file.append($0) }, commit: {}
                )
                try encryptInChunks(encryptor, payload: payload, chunkSize: 4099)
                let finished = try encryptor.finalizeCryptainer()
                let name = "\(goldenCase.profileName)_flightbox"
                let cryptainerName = name + finished.cryptainerSuffix
                try file.bytes.write(to: directory.appendingPathComponent(cryptainerName))
                writer.record(name: name, profileName: goldenCase.profileName, cryptainerName: cryptainerName,
                              offloaded: false, metadataName: "non_ascii", payload: payload)
            }
            for (name, flightboxPayload) in [("file_handle_flightbox", largePayload), ("empty_flightbox", Data())] {
                let cryptainerName = name + flightboxFileSuffix
                let fileHandle = try writer.newFileHandle(named: cryptainerName)
                let encryptor = try CryptainerEncryptor(
                    flightboxFile: singleLayerProfile, metadata: CryptainerMetadata(TestFixtures.asciiMetadataTree),
                    fileHandle: fileHandle
                )
                try encryptInChunks(encryptor, payload: flightboxPayload, chunkSize: 65536)
                _ = try encryptor.finalizeCryptainer()
                try fileHandle.close()
                writer.record(name: name, profileName: singleLayerProfileName, cryptainerName: cryptainerName,
                              offloaded: false, metadataName: "ascii", payload: flightboxPayload)
            }
            try source.seek(toOffset: 0)
            let flightboxFiles = try CryptainerFiles.encryptToFiles(
                profile: singleLayerProfile, layout: .flightboxFile, directory: directory, basename: "Clip.FlightBox",
                source: source, readChunkSize: 10000
            )
            #expect(flightboxFiles == EncryptedFiles(
                cryptainerFile: directory.appendingPathComponent("Clip.flightbox"), payloadFile: nil
            ))
            #expect(!fileManager.fileExists(atPath: directory.appendingPathComponent("Clip.flightbox~").path))
            writer.record(name: "file_helper_flightbox", profileName: singleLayerProfileName,
                          cryptainerName: "Clip.flightbox", offloaded: false, metadataName: nil, payload: payload)

            try writer.writeManifest()
        }
    }
}

/// SHA-256 (FIPS 180-4), for the payload digests of the manifest only: Foundation has no hash function on Linux.
enum Sha256 {
    private static let roundConstants: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    static func hexadecimalDigest(of message: Data) -> String {
        var state: [UInt32] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ]
        var padded = [UInt8](message)
        padded.append(0x80)
        while padded.count % 64 != 56 {
            padded.append(0)
        }
        let bitLength = UInt64(message.count) &* 8
        for shift in stride(from: 56, through: 0, by: -8) {
            padded.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift)))
        }
        var schedule = [UInt32](repeating: 0, count: 64)
        for blockStart in stride(from: 0, to: padded.count, by: 64) {
            for index in 0..<16 {
                let byteIndex = blockStart + 4 * index
                schedule[index] = UInt32(padded[byteIndex]) << 24 | UInt32(padded[byteIndex + 1]) << 16
                    | UInt32(padded[byteIndex + 2]) << 8 | UInt32(padded[byteIndex + 3])
            }
            for index in 16..<64 {
                let previous15 = schedule[index - 15]
                let previous2 = schedule[index - 2]
                let sigma0 = rotateRight(previous15, 7) ^ rotateRight(previous15, 18) ^ (previous15 >> 3)
                let sigma1 = rotateRight(previous2, 17) ^ rotateRight(previous2, 19) ^ (previous2 >> 10)
                schedule[index] = schedule[index - 16] &+ sigma0 &+ schedule[index - 7] &+ sigma1
            }
            var working = state
            for index in 0..<64 {
                let sum1 = rotateRight(working[4], 6) ^ rotateRight(working[4], 11) ^ rotateRight(working[4], 25)
                let choice = (working[4] & working[5]) ^ (~working[4] & working[6])
                let temporary1 = working[7] &+ sum1 &+ choice &+ roundConstants[index] &+ schedule[index]
                let sum0 = rotateRight(working[0], 2) ^ rotateRight(working[0], 13) ^ rotateRight(working[0], 22)
                let majority = (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2])
                let temporary2 = sum0 &+ majority
                working = [temporary1 &+ temporary2, working[0], working[1], working[2],
                           working[3] &+ temporary1, working[4], working[5], working[6]]
            }
            for index in 0..<8 {
                state[index] = state[index] &+ working[index]
            }
        }
        return state.map { String(format: "%08x", $0) }.joined()
    }

    private static func rotateRight(_ value: UInt32, _ count: UInt32) -> UInt32 {
        (value >> count) | (value << (32 - count))
    }
}
