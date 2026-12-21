// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Flightbox file encryptors (OpenSpec change generalize-flightbox-file-format: specs "Swift flightbox file
// encryptor", "Flightbox file getter", "Finished cryptainer of a flightbox file", "Flightbox suffix constants" and
// "Flightbox basename helpers"); the golden flightbox cases are in GoldenCaseTests.swift, the file helper in
// CryptainerFilesTests.swift, and the decryption by wacryptolib of the files written in BindingOutputsTests.swift.

import CWAFlightboxFFI
import Foundation
import Testing
@testable import WAFlightbox

private struct DestinationFailure: Error, Equatable {
    let identifier: Int
}

/// The writes and commits of a flightbox file destination made of closures, in order; a write or a commit can be
/// made to fail.
private final class FlightboxFileRecorder: @unchecked Sendable {
    enum Event: Equatable {
        case write(Data)
        case commit
    }

    private let lock = NSLock()
    private var recordedEvents: [Event] = []
    /// The number of the write call, from 1, which throws `DestinationFailure(identifier: 1)`.
    private let failingWrite: Int?
    /// The number of the commit call, from 1, which throws `DestinationFailure(identifier: 2)`.
    private let failingCommit: Int?

    init(failingWrite: Int? = nil, failingCommit: Int? = nil) {
        self.failingWrite = failingWrite
        self.failingCommit = failingCommit
    }

    var events: [Event] {
        lock.lock()
        defer { lock.unlock() }
        return recordedEvents
    }

    /// The bytes written, end to end.
    var file: Data {
        events.reduce(into: Data()) { file, event in
            if case .write(let bytes) = event {
                file.append(bytes)
            }
        }
    }

    var commitCount: Int { events.filter { $0 == .commit }.count }

    var destination: FlightboxFileDestination {
        .closures(write: { bytes in try self.record(.write(bytes)) }, commit: { try self.record(.commit) })
    }

    private func record(_ event: Event) throws {
        lock.lock()
        defer { lock.unlock() }
        let isWrite = event != .commit
        let callNumber = recordedEvents.filter { ($0 != .commit) == isWrite }.count + 1
        if callNumber == (isWrite ? failingWrite : failingCommit) {
            throw DestinationFailure(identifier: isWrite ? 1 : 2)
        }
        recordedEvents.append(event)
    }
}

extension WAFlightboxTests {
    @Suite struct FlightboxFileTests {
        static let seed: UInt64 = 20_261_221

        /// The contents of the chunks of a flightbox file, of `headLength` bytes of label and head, ended by `tail`.
        static func chunkContents(file fileBytes: Data, headLength: Int, tail: Data) throws -> [Data] {
            let file = Data(fileBytes)
            try #require(file.count >= headLength + tail.count)
            #expect(file.suffix(tail.count) == tail, "the tail at the end of the file")
            var contents: [Data] = []
            var offset = headLength
            let chunksEnd = file.count - tail.count
            while offset < chunksEnd {
                let initialByte = file[offset]
                let additionalInformation = Int(initialByte & 0x1f)
                let headerLength = additionalInformation < 24 ? 1 : 1 + (1 << (additionalInformation - 24))
                try #require(offset + headerLength <= chunksEnd)
                let itemLength = headerLength + (additionalInformation < 24
                    ? additionalInformation
                    : file[(offset + 1)..<(offset + headerLength)].reduce(0) { $0 << 8 | Int($1) })
                try #require(offset + itemLength <= chunksEnd)
                contents.append(try #require(chunkItemContent(file[offset..<(offset + itemLength)])))
                offset += itemLength
            }
            return contents
        }

        /// Run a deterministic flightbox file encryptor over `chunks`, giving the recorder and the finished
        /// cryptainer.
        fileprivate static func runDeterministic(
            profile: DeviceProfile,
            metadata: CryptainerMetadata? = nil,
            options: EncryptorOptions = EncryptorOptions(documentFormat: .cbor),
            chunks: [Data]
        ) throws -> (recorder: FlightboxFileRecorder, finished: FinishedCryptainer) {
            let recorder = FlightboxFileRecorder()
            let encryptor = try deterministicFlightboxFileEncryptor(
                profile: profile, metadata: metadata, options: options, destination: recorder.destination,
                seed: seed
            )
            defer { encryptor.close() }
            for chunk in chunks {
                try encryptor.encrypt(chunk: chunk)
            }
            return (recorder, try encryptor.finalizeCryptainer())
        }

        static func split(_ payload: Data, size: Int) -> [Data] {
            stride(from: 0, to: payload.count, by: size).map { offset in
                Data(payload[offset..<min(offset + size, payload.count)])
            }
        }

        @Test func headIsCommittedBeforeTheCreationReturnsAndTheTailBeforeTheFinalizationReturns() throws {
            let profile = try TestFixtures.goldenProfile(named: "synthetic_all_payload_algos")
            let recorder = FlightboxFileRecorder()
            let encryptor = try CryptainerEncryptor(
                profile: profile, metadata: CryptainerMetadata(TestFixtures.asciiMetadataTree), options: EncryptorOptions(),
                flightboxFileDestination: recorder.destination
            )
            defer { encryptor.close() }
            let creationEvents = recorder.events
            try #require(creationEvents.count == 2)
            guard case .write(let head) = creationEvents[0] else {
                Issue.record("the creation does not start with a write")
                return
            }
            #expect(creationEvents[1] == .commit)
            #expect(head.prefix(flightboxFileLabel.count) == flightboxFileLabel)
            #expect(head.count > flightboxFileLabel.count + 100)

            // One chunk item at most per chunk call, and no commit before the finalization
            try encryptor.encrypt(chunk: TestFixtures.generatedPayload(count: 70001))
            let firstChunkEvents = Array(recorder.events.dropFirst(2))
            try #require(firstChunkEvents.count == 1)
            guard case .write(let firstChunk) = firstChunkEvents[0] else {
                Issue.record("a chunk call commits")
                return
            }
            let firstChunkContent = try #require(chunkItemContent(firstChunk))
            #expect(firstChunkContent.count >= 70000)
            try encryptor.encrypt(chunk: TestFixtures.generatedPayload(count: 5))
            #expect(recorder.events.count <= 4)
            #expect(recorder.commitCount == 1)

            let finished = try encryptor.finalizeCryptainer()
            let events = recorder.events
            #expect(events.last == .commit)
            #expect(recorder.commitCount == 2)
            guard case .write(let remainingBytes) = events[events.count - 2] else {
                Issue.record("the finalization does not write before it commits")
                return
            }
            #expect(remainingBytes.suffix(finished.document.count) == finished.document)
            #expect(finished.documentFormat == .cbor)
            #expect(finished.cryptainerSuffix == ".flightbox")
            #expect(finished.cryptainerSuffix == flightboxFileSuffix)
            let contents = try Self.chunkContents(file: recorder.file, headLength: head.count, tail: finished.document)
            #expect(contents.reduce(0) { $0 + $1.count } >= 70006)

            // The finished cryptainer writes the tail alone
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let tailFile = directory.appendingPathComponent("tail")
            #expect(FileManager.default.createFile(atPath: tailFile.path, contents: nil))
            let tailHandle = try FileHandle(forWritingTo: tailFile)
            try finished.write(to: tailHandle)
            try tailHandle.close()
            #expect(try Data(contentsOf: tailFile) == finished.document)
        }

        @Test func gettersAnswerInEveryState() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let finalized = try CryptainerEncryptor(flightboxFile: profile, write: { _ in }, commit: {})
            let closed = try CryptainerEncryptor(flightboxFile: profile, write: { _ in }, commit: {})
            // The head is written by the creation; the failing write is that of the first chunk item
            let failed = try CryptainerEncryptor(
                profile: profile, metadata: nil, options: EncryptorOptions(),
                flightboxFileDestination: FlightboxFileRecorder(failingWrite: 2).destination
            )
            for step in 0..<3 {
                for encryptor in [finalized, closed, failed] {
                    #expect(encryptor.isFlightboxFile, "step \(step)")
                    #expect(encryptor.isOffloaded, "step \(step)")
                    #expect(encryptor.documentFormat == .cbor, "step \(step)")
                }
                if step == 0 {
                    _ = try finalized.finalizeCryptainer()
                    closed.close()
                    _ = #expect(throws: FlightboxError.self) { try failed.encrypt(chunk: Data(count: 100)) }
                } else if step == 1 {
                    finalized.close()
                    failed.close()
                }
            }
            let inline = try CryptainerEncryptor(inline: profile)
            let offloaded = try CryptainerEncryptor(offloaded: profile) { _ in }
            for encryptor in [inline, offloaded] {
                #expect(!encryptor.isFlightboxFile)
                #expect(try encryptor.finalizeCryptainer().cryptainerSuffix == ".crypt.json")
                encryptor.close()
            }
        }

        @Test func blockCipherOutputsAreOneChunkPerCall() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let payload = TestFixtures.generatedPayload(count: 1 + 15 + 16 + 17)
            let chunks = [payload[0..<1], payload[1..<16], payload[16..<32], payload[32...]].map { Data($0) }
            let recorder = FlightboxFileRecorder()
            let encryptor = try deterministicFlightboxFileEncryptor(
                profile: profile, destination: recorder.destination, seed: Self.seed
            )
            defer { encryptor.close() }
            var outputLengths: [Int] = []
            for chunk in chunks {
                let eventCount = recorder.events.count
                try encryptor.encrypt(chunk: chunk)
                let newEvents = recorder.events.dropFirst(eventCount)
                #expect(newEvents.count <= 1)
                outputLengths.append(newEvents.reduce(0) { length, event in
                    guard case .write(let bytes) = event else { return length }
                    return length + bytes.count
                })
            }
            // No empty write: a chunk call producing nothing writes nothing
            #expect(outputLengths == [0, 17, 17, 17])
            let headLength: Int
            if case .write(let head) = recorder.events[0] {
                headLength = head.count
            } else {
                headLength = 0
            }
            let finished = try encryptor.finalizeCryptainer()
            let contents = try Self.chunkContents(file: recorder.file, headLength: headLength, tail: finished.document)
            #expect(contents.map(\.count) == [16, 16, 16, 16])
        }

        @Test func sameSeedGivesTheOffloadedCborCryptainerFramed() throws {
            let profile = try TestFixtures.goldenProfile(named: "synthetic_all_payload_algos")
            let metadata = CryptainerMetadata(TestFixtures.nonAsciiMetadataTree)
            let chunks = Self.split(TestFixtures.generatedPayload(count: 100_003), size: 4093)
            let flightbox = try Self.runDeterministic(profile: profile, metadata: metadata, chunks: chunks)
            let collector = ByteCollector()
            let offloaded = try deterministicEncryptor(
                profile: profile, metadata: metadata, options: EncryptorOptions(documentFormat: .cbor),
                payloadDestination: .closure { collector.append($0) }, seed: Self.seed
            )
            defer { offloaded.close() }
            for chunk in chunks {
                try offloaded.encrypt(chunk: chunk)
            }
            let offloadedDocument = try offloaded.finalizeCryptainer().document
            #expect(flightbox.finished.document == offloadedDocument)
            guard case .write(let head) = flightbox.recorder.events[0] else {
                Issue.record("no head")
                return
            }
            let contents = try Self.chunkContents(
                file: flightbox.recorder.file, headLength: head.count, tail: flightbox.finished.document
            )
            #expect(contents.reduce(Data(), +) == collector.bytes)
        }

        @Test func sliceSizeDoesNotChangeTheFile() throws {
            let profile = try TestFixtures.goldenProfile(named: "synthetic_all_payload_algos")
            let chunks = Self.split(TestFixtures.generatedPayload(count: 200_000), size: 65539)
            let reference = try Self.runDeterministic(profile: profile, chunks: chunks).recorder.file
            for sliceSize in [16, 4112, 1 << 20] {
                let file = try Self.runDeterministic(
                    profile: profile,
                    options: EncryptorOptions(documentFormat: .cbor, payloadProcessingSliceSize: sliceSize),
                    chunks: chunks
                ).recorder.file
                #expect(file == reference, "slice size \(sliceSize)")
            }
        }

        @Test func documentsAreWaCborWhateverTheFormatOfTheOptions() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let chunks = [TestFixtures.generatedPayload(count: 1000)]
            let withCbor = try Self.runDeterministic(profile: profile, chunks: chunks)
            for options in [EncryptorOptions(), EncryptorOptions(documentFormat: .extendedJson)] {
                let result = try Self.runDeterministic(profile: profile, options: options, chunks: chunks)
                #expect(result.recorder.file == withCbor.recorder.file)
                #expect(result.finished.documentFormat == .cbor)
            }
            let encryptor = try CryptainerEncryptor(
                flightboxFile: profile, options: EncryptorOptions(documentFormat: .extendedJson), write: { _ in },
                commit: {}
            )
            #expect(encryptor.documentFormat == .cbor)
            encryptor.close()
        }

        @Test func refusedCreationWritesNothing() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let recorder = FlightboxFileRecorder()
            let metadataError = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(
                    profile: profile, metadata: ["$uuid": "0123"], options: EncryptorOptions(),
                    flightboxFileDestination: recorder.destination
                )
            }
            #expect(metadataError?.status == .decodingError)
            let optionsError = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(
                    profile: profile, metadata: nil,
                    options: EncryptorOptions(documentFormat: .cbor, payloadProcessingSliceSize: 17),
                    flightboxFileDestination: recorder.destination
                )
            }
            #expect(optionsError?.status == .invalidArgument)
            #expect(recorder.events.isEmpty)
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func destinationFailingAtTheCreationGivesNoEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            for (recorder, identifier) in [
                (FlightboxFileRecorder(failingWrite: 1), 1), (FlightboxFileRecorder(failingCommit: 1), 2),
            ] {
                let error = #expect(throws: FlightboxError.self) {
                    try CryptainerEncryptor(
                        profile: profile, metadata: nil, options: EncryptorOptions(),
                        flightboxFileDestination: recorder.destination
                    )
                }
                #expect(error?.status == .sinkWriteFailure)
                #expect(error?.underlyingError as? DestinationFailure == DestinationFailure(identifier: identifier))
                #expect(recorder.commitCount == 0)
                #expect(TestFixtures.liveHandleCounts == before)
            }
        }

        @Test func writeClosureFailingAtAChunkCallFailsTheEncryptor() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let recorder = FlightboxFileRecorder(failingWrite: 2)
            let encryptor = try CryptainerEncryptor(
                profile: profile, metadata: nil, options: EncryptorOptions(),
                flightboxFileDestination: recorder.destination
            )
            let error = #expect(throws: FlightboxError.self) { try encryptor.encrypt(chunk: Data(count: 10000)) }
            #expect(error?.status == .sinkWriteFailure)
            #expect(error?.underlyingError as? DestinationFailure == DestinationFailure(identifier: 1))
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
            #expect(recorder.events.count == 2)
            encryptor.close()
        }

        @Test func commitClosureFailingAtTheFinalizationThrowsTheSinkWriteFailure() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let recorder = FlightboxFileRecorder(failingCommit: 2)
            let encryptor = try CryptainerEncryptor(
                flightboxFile: profile,
                write: { bytes in try recorder.destinationWrite(bytes) },
                commit: { try recorder.destinationCommit() }
            )
            try encryptor.encrypt(chunk: Data(count: 10))
            let error = #expect(throws: FlightboxError.self) { try encryptor.finalizeCryptainer() }
            #expect(error?.status == .sinkWriteFailure)
            #expect(error?.underlyingError as? DestinationFailure == DestinationFailure(identifier: 2))
            // The description is that of the status
            #expect(error?.description == FlightboxError(status: .sinkWriteFailure).description)
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
            encryptor.close()
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
        }

        @Test func useAfterFinalizationOrCloseThrowsTheWrongStateError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let finalized = try CryptainerEncryptor(flightboxFile: profile, write: { _ in }, commit: {})
            _ = try finalized.finalizeCryptainer()
            #expect(throws: FlightboxError(status: .wrongState)) { try finalized.encrypt(chunk: Data(count: 1)) }
            #expect(throws: FlightboxError(status: .wrongState)) { try finalized.finalizeCryptainer() }
            finalized.close()
            let closed = try CryptainerEncryptor(flightboxFile: profile, write: { _ in }, commit: {})
            closed.close()
            closed.close()
            #expect(throws: FlightboxError(status: .wrongState)) { try closed.encrypt(chunk: Data(count: 1)) }
            #expect(throws: FlightboxError(status: .wrongState)) { try closed.finalizeCryptainer() }
        }

        @Test func callsFromTheDestinationThrowTheWrongStateError() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            final class Holder: @unchecked Sendable {
                var encryptor: CryptainerEncryptor?
                var reentrantErrors: [FlightboxError] = []
            }
            let holder = Holder()
            let encryptor = try CryptainerEncryptor(
                flightboxFile: profile,
                write: { _ in
                    guard let encryptor = holder.encryptor else { return }
                    do {
                        try encryptor.encrypt(chunk: Data(count: 1))
                    } catch let error as FlightboxError {
                        holder.reentrantErrors.append(error)
                    }
                },
                commit: {
                    // Closing from the destination ends the encryptor once the destination returns
                    holder.encryptor?.close()
                }
            )
            holder.encryptor = encryptor
            try encryptor.encrypt(chunk: Data(count: 100))
            #expect(holder.reentrantErrors == [FlightboxError(status: .wrongState)])
            // The commit of the finalization closes the encryptor: the finalization then throws
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.finalizeCryptainer() }
            #expect(holder.reentrantErrors.count == 2)
            #expect(TestFixtures.liveHandleCounts == before)
            #expect(throws: FlightboxError(status: .wrongState)) { try encryptor.encrypt(chunk: Data(count: 1)) }
            holder.encryptor = nil
        }

        @Test func fileHandleHoldsTheHeadOnceCreatedAndTheWholeFileOnceFinalized() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let payload = TestFixtures.generatedPayload(count: 10000)
            let expected = try Self.runDeterministic(profile: profile, chunks: Self.split(payload, size: 777))
            guard case .write(let expectedHead) = expected.recorder.events[0] else {
                Issue.record("no head")
                return
            }
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let file = directory.appendingPathComponent("clip.flightbox~")
            #expect(FileManager.default.createFile(atPath: file.path, contents: nil))
            let handle = try FileHandle(forWritingTo: file)
            let encryptor = try deterministicFlightboxFileEncryptor(
                profile: profile, options: EncryptorOptions(documentFormat: .cbor), destination: .fileHandle(handle),
                seed: Self.seed
            )
            defer { encryptor.close() }
            #expect(try Data(contentsOf: file) == expectedHead)
            try encryptInChunks(encryptor, payload: payload, chunkSize: 777)
            let finished = try encryptor.finalizeCryptainer()
            #expect(finished == expected.finished)
            #expect(try Data(contentsOf: file) == expected.recorder.file)
            // The handle stays open
            try handle.write(contentsOf: Data([0x2a]))
            try handle.close()
            #expect(try Data(contentsOf: file) == expected.recorder.file + Data([0x2a]))
        }

        @Test func failingFileHandleThrowsTheSinkWriteFailure() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let before = TestFixtures.liveHandleCounts
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let file = directory.appendingPathComponent("read-only-handle")
            #expect(FileManager.default.createFile(atPath: file.path, contents: Data()))
            // A handle opened for reading: writing the head to it fails
            let readingHandle = try FileHandle(forReadingFrom: file)
            defer { try? readingHandle.close() }
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(flightboxFile: profile, fileHandle: readingHandle)
            }
            #expect(error?.status == .sinkWriteFailure)
            #expect(error?.underlyingError != nil)
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func flightboxFileNamesAndConstants() {
            #expect(flightboxFileSuffix == ".flightbox")
            #expect(temporaryFileSuffix == "~")
            #expect(CryptainerFiles.normalizedCryptainerBasename("Clip.FlightBox") == "Clip")
            let normalized = CryptainerFiles.normalizedCryptainerBasename("Clip.FlightBox")
            #expect(CryptainerFiles.flightboxFileName(basename: normalized) == "Clip.flightbox")
            #expect(CryptainerFiles.flightboxFileName(basename: "Clip.FlightBox") == "Clip.flightbox")
            #expect(CryptainerFiles.flightboxFileName(basename: "Clip.CRYPT") == "Clip.flightbox")
            #expect(CryptainerFiles.flightboxFileName(basename: "clip.crypt.json") == "clip.flightbox")
            #expect(CryptainerFiles.flightboxFileName(basename: "clip.flightbox.flightbox") == "clip.flightbox.flightbox")
            #expect(CryptainerFiles.flightboxFileName(basename: "Report.FLIGHTBOX") == "Report.flightbox")
            #expect(CryptainerFiles.cryptainerFileName(basename: "clip.FLIGHTBOX", format: .cbor) == "clip.crypt.cbor")
            #expect(CryptainerFiles.normalizedCryptainerBasename("clip.flightbox~") == "clip.flightbox~")
        }
    }
}

private extension FlightboxFileRecorder {
    /// The write closure of `destination`, for the public creation.
    func destinationWrite(_ bytes: Data) throws {
        guard case .closures(let write, _) = destination else { return }
        try write(bytes)
    }

    /// The commit closure of `destination`, for the public creation.
    func destinationCommit() throws {
        guard case .closures(_, let commit) = destination else { return }
        try commit()
    }
}
