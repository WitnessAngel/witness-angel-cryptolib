// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation
import Testing
@testable import WAFlightbox

private struct DestinationFailure: Error, Equatable {
    let identifier: Int
}

extension WAFlightboxTests {
    @Suite struct EncryptorTests {
        /// The golden case used for byte comparisons: the single-layer profile, WA-CBOR, offloaded, no metadata.
        static func offloadedGoldenCase() throws -> GoldenCase {
            try #require(TestFixtures.goldenCases.first {
                $0.name == "cbor_key_ciphertexts_01_single_layer_cbor/cbor/offloaded/no_metadata"
            })
        }

        @Test func inlineEncryptionGivesADocumentOfTheChosenFormat() throws {
            let profile = try TestFixtures.singleLayerProfile()
            for documentFormat in DocumentFormat.allCases {
                let encryptor = try CryptainerEncryptor(
                    inline: profile, metadata: ["device_id": "fb-07"], options: EncryptorOptions(documentFormat: documentFormat)
                )
                #expect(encryptor.documentFormat == documentFormat)
                try encryptor.encrypt(chunk: Data("first chunk".utf8))
                try encryptor.encrypt(chunk: Data())
                try encryptor.encrypt(chunk: [UInt8](repeating: 7, count: 5000))
                let finished = try encryptor.finalizeCryptainer()
                #expect(finished.documentFormat == documentFormat)
                #expect(finished.cryptainerSuffix == documentFormat.cryptainerSuffix)
                #expect(!finished.document.isEmpty)
                if documentFormat == .extendedJson {
                    #expect(finished.document.first == UInt8(ascii: "{"))
                } else {
                    // A WA-CBOR map
                    #expect((try #require(finished.document.first)) >> 5 == 5)
                }
            }
        }

        @Test func operatingSystemRandomnessGivesDifferentCryptainers() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let payload = Data("same payload".utf8)
            let first = try CryptainerEncryptor.encryptPayloadInOneCall(profile: profile, payload: payload)
            let second = try CryptainerEncryptor.encryptPayloadInOneCall(profile: profile, payload: payload)
            #expect(first != second)
        }

        @Test func dataSlicesGiveTheBytesOfFreshData() throws {
            let goldenCase = try Self.offloadedGoldenCase()
            let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
            var padded = Data([0xaa, 0xbb, 0xcc])
            padded.append(goldenCase.payload)
            padded.append(Data([0xdd]))
            let payloadSlice = padded[3..<(3 + goldenCase.payload.count)]
            #expect(payloadSlice.startIndex != 0)

            func run(chunks: [any ContiguousBytes]) throws -> (Data, Data) {
                let collector = ByteCollector()
                let encryptor = try deterministicEncryptor(
                    profile: profile, metadata: nil, options: goldenCase.options,
                    payloadDestination: .closure { collector.append($0) }, seed: goldenCase.seed,
                    startTime: goldenCase.startTime
                )
                for chunk in chunks {
                    try encryptor.encrypt(chunk: chunk)
                }
                return (try encryptor.finalizeCryptainer().document, collector.bytes)
            }

            var sliceChunks: [any ContiguousBytes] = []
            var freshChunks: [any ContiguousBytes] = []
            var offset = payloadSlice.startIndex
            while offset < payloadSlice.endIndex {
                let end = min(offset + 1000, payloadSlice.endIndex)
                let slice = payloadSlice[offset..<end]
                sliceChunks.append(slice)
                freshChunks.append(Data(slice))
                offset = end
            }
            let fromSlices = try run(chunks: sliceChunks)
            let fromFreshData = try run(chunks: freshChunks)
            #expect(fromSlices.0 == fromFreshData.0)
            #expect(fromSlices.1 == fromFreshData.1)
            #expect(fromSlices.0 == goldenCase.cryptainer)
            #expect(fromSlices.1 == goldenCase.payloadCiphertext)

            // Byte arrays and raw buffers give the same bytes
            let fromByteArray = try run(chunks: [[UInt8](goldenCase.payload)])
            #expect(fromByteArray.0 == goldenCase.cryptainer)
            let fromRawBuffer = try goldenCase.payload.withUnsafeBytes { bytes in try run(chunks: [bytes]) }
            #expect(fromRawBuffer.0 == goldenCase.cryptainer)
        }

        @Test func useAfterFinalizationOrCloseThrowsTheWrongStateError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let finishedEncryptor = try CryptainerEncryptor(inline: profile)
            _ = try finishedEncryptor.finalizeCryptainer()
            let closedEncryptor = try CryptainerEncryptor(inline: profile)
            closedEncryptor.close()
            for encryptor in [finishedEncryptor, closedEncryptor] {
                let chunkError = #expect(throws: FlightboxError.self) { try encryptor.encrypt(chunk: Data([1])) }
                #expect(chunkError?.status == .wrongState)
                let finalizeError = #expect(throws: FlightboxError.self) { try encryptor.finalizeCryptainer() }
                #expect(finalizeError?.status == .wrongState)
                encryptor.close()
                encryptor.close()
                #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data()) }
            }
        }

        @Test func closeAndDeinitReleaseTheNativeEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            var encryptor: CryptainerEncryptor? = try CryptainerEncryptor(inline: profile)
            try encryptor?.encrypt(chunk: Data(count: 100))
            #expect(TestFixtures.liveHandleCounts.encryptors == before.encryptors + 1)
            encryptor = nil
            #expect(TestFixtures.liveHandleCounts.encryptors == before.encryptors)

            let closedEncryptor = try CryptainerEncryptor(offloaded: profile) { _ in }
            #expect(TestFixtures.liveHandleCounts.encryptors == before.encryptors + 1)
            closedEncryptor.close()
            #expect(TestFixtures.liveHandleCounts.encryptors == before.encryptors)

            let finishedEncryptor = try CryptainerEncryptor(inline: profile)
            _ = try finishedEncryptor.finalizeCryptainer()
            #expect(TestFixtures.liveHandleCounts.encryptors == before.encryptors)
            _ = try CryptainerEncryptor.encryptPayloadInOneCall(profile: profile, payload: Data(count: 10))
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func failingClosureIsRethrownAndFailsTheEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let encryptor = try CryptainerEncryptor(offloaded: profile) { _ in
                throw DestinationFailure(identifier: 7)
            }
            // The first slice of payload ciphertext is delivered once enough bytes are given
            let error = #expect(throws: DestinationFailure.self) {
                try encryptor.encrypt(chunk: Data(count: 10000))
            }
            #expect(error == DestinationFailure(identifier: 7))
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
            encryptor.close()
        }

        @Test func gettersAnswerInEveryState() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let cborOptions = EncryptorOptions(documentFormat: .cbor)
            let inlineEncryptor = try CryptainerEncryptor(inline: profile)
            let offloadedEncryptor = try CryptainerEncryptor(offloaded: profile, options: cborOptions) { _ in }
            let failingEncryptor = try CryptainerEncryptor(offloaded: profile, options: cborOptions) { _ in
                throw DestinationFailure(identifier: 9)
            }
            func expectGetters() {
                #expect(inlineEncryptor.documentFormat == .extendedJson)
                #expect(!inlineEncryptor.isOffloaded)
                for encryptor in [offloadedEncryptor, failingEncryptor] {
                    #expect(encryptor.documentFormat == .cbor)
                    #expect(encryptor.isOffloaded)
                }
            }
            expectGetters()
            try inlineEncryptor.encrypt(chunk: Data(count: 10))
            try offloadedEncryptor.encrypt(chunk: Data(count: 10))
            #expect(throws: DestinationFailure(identifier: 9)) { try failingEncryptor.encrypt(chunk: Data(count: 10000)) }
            expectGetters()
            _ = try inlineEncryptor.finalizeCryptainer()
            _ = try offloadedEncryptor.finalizeCryptainer()
            expectGetters()
            for encryptor in [inlineEncryptor, offloadedEncryptor, failingEncryptor] {
                encryptor.close()
            }
            expectGetters()
        }

        @Test func closureFailingAtFinalizationIsRethrown() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let encryptor = try CryptainerEncryptor(offloaded: profile) { _ in
                throw DestinationFailure(identifier: 8)
            }
            try encryptor.encrypt(chunk: Data(count: 10))
            #expect(throws: DestinationFailure(identifier: 8)) { try encryptor.finalizeCryptainer() }
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
        }

        @Test func failingFileHandleIsRethrownAndFailsTheEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let file = directory.appendingPathComponent("read-only-handle")
            #expect(FileManager.default.createFile(atPath: file.path, contents: Data()))
            // A handle opened for reading: writing to it fails
            let readingHandle = try FileHandle(forReadingFrom: file)
            defer { try? readingHandle.close() }
            let encryptor = try CryptainerEncryptor(offloaded: profile, payloadFileHandle: readingHandle)
            #expect(throws: (any Error).self) { try encryptor.encrypt(chunk: Data(count: 10000)) }
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
        }

        @Test func fileHandleOutputsEqualTheGoldenBytesAndStayOpen() throws {
            let goldenCase = try Self.offloadedGoldenCase()
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payloadFile = directory.appendingPathComponent("payload")
            #expect(FileManager.default.createFile(atPath: payloadFile.path, contents: nil))
            let handle = try FileHandle(forWritingTo: payloadFile)
            let encryptor = try deterministicEncryptor(
                profile: DeviceProfile(cbor: goldenCase.profileCbor), metadata: nil, options: goldenCase.options,
                payloadDestination: .fileHandle(handle), seed: goldenCase.seed, startTime: goldenCase.startTime
            )
            try encryptInChunks(encryptor, payload: goldenCase.payload, chunkSize: 17)
            #expect(try encryptor.finalizeCryptainer().document == goldenCase.cryptainer)
            try handle.write(contentsOf: Data([0x2a]))
            try handle.close()
            var expected = goldenCase.payloadCiphertext
            expected.append(0x2a)
            #expect(try Data(contentsOf: payloadFile) == expected)
        }

        @Test func callsFromThePayloadClosureThrowTheWrongStateError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            final class Holder: @unchecked Sendable {
                var encryptor: CryptainerEncryptor?
                var reentrantErrors: [FlightboxError] = []
            }
            let holder = Holder()
            let encryptor = try CryptainerEncryptor(offloaded: profile) { _ in
                guard let encryptor = holder.encryptor else { return }
                do {
                    try encryptor.encrypt(chunk: Data(count: 1))
                } catch let error as FlightboxError {
                    holder.reentrantErrors.append(error)
                }
                do {
                    _ = try encryptor.finalizeCryptainer()
                } catch let error as FlightboxError {
                    holder.reentrantErrors.append(error)
                }
            }
            holder.encryptor = encryptor
            try encryptor.encrypt(chunk: Data(count: 10000))
            #expect(holder.reentrantErrors == [FlightboxError(status: .wrongState), FlightboxError(status: .wrongState)])
            // The encryptor itself is unaffected
            try encryptor.encrypt(chunk: Data(count: 10))
            _ = try encryptor.finalizeCryptainer()
            holder.encryptor = nil
        }

        @Test func closeFromThePayloadClosureEndsTheEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            final class Holder: @unchecked Sendable {
                weak var encryptor: CryptainerEncryptor?
            }
            let holder = Holder()
            let encryptor = try CryptainerEncryptor(offloaded: profile) { _ in
                holder.encryptor?.close()
            }
            holder.encryptor = encryptor
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 10000)) }
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
        }

        @Test func nativePanicGivesTheInternalErrorThenTheWrongStateError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let encryptor = try CryptainerEncryptor(inline: profile)
            try encryptor.encrypt(chunk: Data(count: 10))
            let panicStatus = try encryptor.withNativeEncryptor { wa_ffi_test_encryptor_trigger_panic($0) }
            #expect(panicStatus == WA_FFI_STATUS_INTERNAL_ERROR)
            // The native encryptor refuses every call from then on, and the Swift encryptor fails
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
        }

        @Test func encryptorIsUsedFromSeveralTasks() async throws {
            let goldenCase = try Self.offloadedGoldenCase()
            let collector = ByteCollector()
            let profile = try DeviceProfile(cbor: goldenCase.profileCbor)
            let options = goldenCase.options
            let seed = goldenCase.seed
            let startTime = goldenCase.startTime
            let encryptor = try await Task.detached {
                try deterministicEncryptor(
                    profile: profile, metadata: nil, options: options,
                    payloadDestination: .closure { collector.append($0) }, seed: seed, startTime: startTime
                )
            }.value
            let payload = goldenCase.payload
            try await Task.detached {
                try encryptInChunks(encryptor, payload: payload, chunkSize: 16)
            }.value
            let finished = try await Task.detached { try encryptor.finalizeCryptainer() }.value
            #expect(finished.document == goldenCase.cryptainer)
            #expect(collector.bytes == goldenCase.payloadCiphertext)
        }

        @Test func concurrentCallsAreSerialized() async throws {
            let profile = try TestFixtures.singleLayerProfile()
            let collector = ByteCollector()
            let encryptor = try CryptainerEncryptor(offloaded: profile) { collector.append($0) }
            let chunkCount = 64
            try await withThrowingTaskGroup(of: Void.self) { group in
                for _ in 0..<chunkCount {
                    group.addTask { try encryptor.encrypt(chunk: Data(count: 1024)) }
                }
                try await group.waitForAll()
            }
            let finished = try encryptor.finalizeCryptainer()
            #expect(!finished.document.isEmpty)
            // Every slice was delivered once: the ciphertext of AES or ChaCha20 layers has the payload's length,
            // whatever the cipher and the order of the identical chunks
            #expect(collector.bytes.count >= chunkCount * 1024)
        }

        @Test func closeRacingWithChunkCallsIsSafe() async throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            for round in 0..<20 {
                let encryptor = try CryptainerEncryptor(offloaded: profile) { _ in }
                await withTaskGroup(of: Void.self) { group in
                    for _ in 0..<8 {
                        group.addTask {
                            for _ in 0..<10 {
                                do {
                                    try encryptor.encrypt(chunk: Data(count: 4096))
                                } catch {
                                    #expect(error as? FlightboxError == FlightboxError(status: .wrongState))
                                    return
                                }
                            }
                        }
                    }
                    group.addTask {
                        if round % 2 == 0 {
                            await Task.yield()
                        }
                        encryptor.close()
                    }
                }
                #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data()) }
            }
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func oneCallOperationGivesTheInlineDocument() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let document = try CryptainerEncryptor.encryptPayloadInOneCall(
                profile: profile, payload: Data("whole payload".utf8), metadata: ["sequence": 1],
                options: EncryptorOptions(documentFormat: .cbor)
            )
            #expect((try #require(document.first)) >> 5 == 5)
            // Errors of the creation are thrown by the one-call operation as well
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor.encryptPayloadInOneCall(
                    profile: profile, payload: Data(), metadata: ["$uuid": "0123"]
                )
            }
            #expect(error?.status == .decodingError)
        }
    }
}
