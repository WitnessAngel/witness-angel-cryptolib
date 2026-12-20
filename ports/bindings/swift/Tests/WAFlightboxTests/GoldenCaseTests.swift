// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
@testable import WAFlightbox

extension WAFlightboxTests {
    /// The golden parity cases of ports/bindings/golden_parity_cases reproduced through the Swift API of the
    /// test-support build.
    @Suite struct GoldenCaseTests {
        @Test func everyGoldenCaseIsRead() {
            #expect(TestFixtures.goldenCases.count == 48)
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
    }
}
