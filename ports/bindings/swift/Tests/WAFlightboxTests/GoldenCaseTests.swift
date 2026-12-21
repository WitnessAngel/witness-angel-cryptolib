// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
@testable import WAFlightbox

extension WAFlightboxTests {
    /// The golden parity cases of ports/bindings/golden_parity_cases reproduced through the Swift API of the
    /// test-support build. A flightbox file case is replayed both as the offloaded WA-CBOR encryptor, whose document is
    /// the tail and whose payload ciphertext is the content of the chunks, and as a flightbox file encryptor, whose
    /// file is compared whole.
    @Suite struct GoldenCaseTests {
        @Test func everyGoldenCaseIsRead() {
            #expect(TestFixtures.goldenCases.count == 69)
            #expect(TestFixtures.goldenCases.filter { $0.flightboxFileHex != nil }.count == 21)
            #expect(Set(TestFixtures.goldenCases.map(\.profileName)).count == 6)
        }

        @Test(arguments: TestFixtures.goldenCases)
        func goldenCaseWithClosureOutputs(goldenCase: GoldenCase) throws {
            let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
            let metadata = goldenCase.metadataCbor.map { CryptainerMetadata(waCbor: $0) }
            for chunkSize in goldenCase.chunkSizes {
                let collector = ByteCollector()
                let destination: PayloadDestination? = goldenCase.offloaded
                    ? .closure { collector.append($0) }
                    : nil
                let encryptor = try deterministicEncryptor(
                    profile: profile, metadata: metadata, options: goldenCase.options,
                    payloadDestination: destination, seed: goldenCase.seed, startTime: goldenCase.startTime
                )
                try encryptInChunks(encryptor, payload: goldenCase.payload, chunkSize: chunkSize)
                let finished = try encryptor.finalizeCryptainer()
                #expect(finished.document == goldenCase.cryptainer, "chunk size \(chunkSize)")
                #expect(collector.bytes == goldenCase.payloadCiphertext, "chunk size \(chunkSize)")
                #expect(finished.documentFormat == goldenCase.options.documentFormat)
            }
        }

        /// The same bytes through a metadata tree encoded by the Swift encoder, and file handles.
        @Test(arguments: TestFixtures.goldenCases.filter { $0.metadataDescription != nil })
        func goldenCaseWithMetadataTreeAndFileHandles(goldenCase: GoldenCase) throws {
            let tree = try #require(goldenCase.metadataDescription).metadataValue()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payloadFile = directory.appendingPathComponent("payload")
            let cryptainerFile = directory.appendingPathComponent("cryptainer")
            for file in [payloadFile, cryptainerFile] {
                #expect(FileManager.default.createFile(atPath: file.path, contents: nil))
            }
            let payloadHandle = try FileHandle(forWritingTo: payloadFile)
            let cryptainerHandle = try FileHandle(forWritingTo: cryptainerFile)
            let encryptor = try deterministicEncryptor(
                profile: DeviceProfile(cbor: goldenCase.profileCbor), metadata: CryptainerMetadata(tree),
                options: goldenCase.options,
                payloadDestination: goldenCase.offloaded ? .fileHandle(payloadHandle) : nil,
                seed: goldenCase.seed, startTime: goldenCase.startTime
            )
            try encryptInChunks(encryptor, payload: goldenCase.payload, chunkSize: 4099)
            try encryptor.finalizeCryptainer().write(to: cryptainerHandle)
            // The handles stay open: the layer never closes a handle it was given
            try payloadHandle.write(contentsOf: Data())
            try cryptainerHandle.write(contentsOf: Data())
            try payloadHandle.close()
            try cryptainerHandle.close()
            #expect(try Data(contentsOf: cryptainerFile) == goldenCase.cryptainer)
            #expect(try Data(contentsOf: payloadFile) == goldenCase.payloadCiphertext)
        }

        /// The flightbox file cases through closures: the whole file, written by the creation then the chunk calls
        /// then the finalization, committed once after the head and once after the tail.
        @Test(arguments: TestFixtures.goldenCases.filter { $0.flightboxFileHex != nil })
        func goldenFlightboxFileWithClosures(goldenCase: GoldenCase) throws {
            let expectedFile = try #require(goldenCase.flightboxFile)
            let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
            let metadata = goldenCase.metadataCbor.map { CryptainerMetadata(waCbor: $0) }
            for chunkSize in goldenCase.chunkSizes {
                let file = ByteCollector()
                let commits = ByteCollector()
                let encryptor = try deterministicFlightboxFileEncryptor(
                    profile: profile, metadata: metadata, options: goldenCase.options,
                    destination: .closures(write: { file.append($0) }, commit: { commits.append(Data()) }),
                    seed: goldenCase.seed, startTime: goldenCase.startTime
                )
                #expect(commits.calls == 1, "chunk size \(chunkSize)")
                try encryptInChunks(encryptor, payload: goldenCase.payload, chunkSize: chunkSize)
                let finished = try encryptor.finalizeCryptainer()
                #expect(commits.calls == 2, "chunk size \(chunkSize)")
                #expect(file.bytes == expectedFile, "chunk size \(chunkSize)")
                #expect(finished.document == goldenCase.cryptainer, "chunk size \(chunkSize)")
                #expect(finished.cryptainerSuffix == flightboxFileSuffix)
            }
        }

        /// The flightbox file cases written to a file handle, with the metadata tree encoded by the Swift encoder
        /// when the case describes it.
        @Test(arguments: TestFixtures.goldenCases.filter { $0.flightboxFileHex != nil })
        func goldenFlightboxFileWithAFileHandle(goldenCase: GoldenCase) throws {
            let expectedFile = try #require(goldenCase.flightboxFile)
            let metadata = try goldenCase.metadataDescription.map { CryptainerMetadata(try $0.metadataValue()) }
                ?? goldenCase.metadataCbor.map { CryptainerMetadata(waCbor: $0) }
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            // The chunk items of the file are the outputs of the chunk calls: the chunk size is part of the case
            for chunkSize in goldenCase.chunkSizes {
                let file = directory.appendingPathComponent("chunks_\(chunkSize).flightbox~")
                #expect(FileManager.default.createFile(atPath: file.path, contents: nil))
                let fileHandle = try FileHandle(forWritingTo: file)
                let encryptor = try deterministicFlightboxFileEncryptor(
                    profile: DeviceProfile(cbor: goldenCase.profileCbor), metadata: metadata,
                    options: goldenCase.options, destination: .fileHandle(fileHandle), seed: goldenCase.seed,
                    startTime: goldenCase.startTime
                )
                try encryptInChunks(encryptor, payload: goldenCase.payload, chunkSize: chunkSize)
                #expect(try encryptor.finalizeCryptainer().document == goldenCase.cryptainer)
                try fileHandle.close()
                #expect(try Data(contentsOf: file) == expectedFile, "chunk size \(chunkSize)")
            }
        }
    }
}
