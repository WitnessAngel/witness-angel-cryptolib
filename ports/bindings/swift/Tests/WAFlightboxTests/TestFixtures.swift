// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation
import Testing
@testable import WAFlightbox

/// Every test, run one at a time: the live handle counters of the test-support library are process-wide, so that a
/// test counting them must not run beside another creating handles. Each file adds its suite in an extension.
@Suite(.serialized) struct WAFlightboxTests {}

enum TestFixtures {
    /// The root of the repository, from the path of this file (ports/bindings/swift/Tests/WAFlightboxTests/), or
    /// the copy of the files which the tests read in the host application of a physical device, whose sandbox has
    /// not the sources (ports/bindings/swift/device_test_host/).
    static let repositoryDirectory: URL = {
        if let bundled = Bundle.main.resourceURL?.appendingPathComponent("repository"),
            FileManager.default.fileExists(atPath: bundled.path)
        {
            return bundled
        }
        var directory = URL(fileURLWithPath: #filePath)
        for _ in 0..<6 {
            directory.deleteLastPathComponent()
        }
        return directory
    }()

    static let goldenCasesFile = repositoryDirectory.appendingPathComponent(
        "ports/bindings/golden_parity_cases/cases.json"
    )
    static let deviceProfileSamplesFile = repositoryDirectory.appendingPathComponent(
        "ports/reimplementations/rust/test_vectors/device_profile_samples.json"
    )

    /// The golden cases of ports/bindings/golden_parity_cases/cases.json.
    static let goldenCases: [GoldenCase] = {
        do {
            return try JSONDecoder().decode([GoldenCase].self, from: Data(contentsOf: goldenCasesFile))
        } catch {
            Issue.record("cannot read \(goldenCasesFile.path): \(error)")
            return []
        }
    }()

    /// One golden case of each profile, inline, Extended JSON, without metadata.
    static var goldenProfileCases: [GoldenCase] {
        goldenCases.filter { !$0.offloaded && $0.documentFormat == "json" && $0.metadataCborBase64 == nil }
    }

    static func goldenProfile(named profileName: String) throws -> DeviceProfile {
        let goldenCase = try #require(goldenCases.first { $0.profileName == profileName })
        return try DeviceProfile(cbor: goldenCase.profileCbor)
    }

    /// The profile of the first golden case, with one RSA trustee and a single layer.
    static func singleLayerProfile() throws -> DeviceProfile {
        try goldenProfile(named: "cbor_key_ciphertexts_01_single_layer_cbor")
    }

    /// The payload generator of the other bindings' output tests: byte i is (7 i + i / 65521) mod 256.
    static func generatedPayload(count: Int) -> Data {
        Data((0..<count).map { index in UInt8(truncatingIfNeeded: index &* 7 &+ index / 65521) })
    }

    /// The `ascii` sample of METADATA_SAMPLES in the interop suite.
    static let asciiMetadataTree: MetadataValue = [
        "device_id": "fb-07",
        "sequence": 42,
        "negative": .integer(-(1 << 40)),
        "flags": [true, false, nil],
        "recording_uid": .uuid(UUID(uuidString: "12345678-1234-4234-8234-123456789abc") ?? UUID()),
        "raw": .bytes(Data([0x00, 0x01, 0xfe, 0xff])),
        "empty": .map([:]),
    ]

    /// The `non_ascii` sample of METADATA_SAMPLES in the interop suite (U+2014 is the dash of its label).
    static let nonAsciiMetadataTree: MetadataValue = [
        "label": "Caf\u{e9} \u{2014} \u{6771}\u{4eac} \u{1f681}",
        "\u{e9}t\u{e9}": ["tags": ["\u{fc}", "\u{3c0}", ""], "count": 0],
        "quote\"and\\backslash\n": "\u{7f}\u{01}",
    ]

    /// dump_to_cbor_bytes of the two samples by wacryptolib, computed on 2026-11-23.
    static let asciiMetadataWaCborHex =
        "a763726177440001feff65656d707479a065666c61677383f5f4f6686e656761746976653b000000ffffffffff6873657175656e63"
        + "65182a696465766963655f69646566622d30376d7265636f7264696e675f756964d8255012345678123442348234123456789abc"
    static let nonAsciiMetadataWaCborHex =
        "a3656c6162656c75436166c3a920e2809420e69db1e4baac20f09f9a8165c3a974c3a9a264746167738362c3bc62cf806065636f75"
        + "6e74007471756f746522616e645c6261636b736c6173680a627f01"

    /// A new empty directory, removed by the caller.
    static func makeTemporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
            "wa_flightbox_swift_tests_\(UUID().uuidString)"
        )
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        return directory
    }

    /// The number of native profiles and encryptors not yet released, in the whole process.
    static var liveHandleCounts: (profiles: UInt64, encryptors: UInt64) {
        (wa_ffi_test_live_profile_count(), wa_ffi_test_live_encryptor_count())
    }
}

/// A golden case of ports/bindings/golden_parity_cases/cases.json.
struct GoldenCase: Decodable, Sendable, CustomTestStringConvertible {
    let name: String
    let profileCborBase64: String
    let payloadBase64: String
    let chunkSizes: [Int]
    let metadataCborBase64: String?
    let metadataName: String?
    let metadataDescription: MetadataDescription?
    let documentFormat: String
    let offloaded: Bool
    let seed: UInt64
    let startTime: UInt64
    let cryptainerBase64: String
    let payloadCiphertextBase64: String
    /// The whole flightbox file, for a flightbox file case; its cryptainer is then the tail, and its payload
    /// ciphertext the content of the chunks.
    let flightboxFileHex: String?

    enum CodingKeys: String, CodingKey {
        case name
        case profileCborBase64 = "profile_cbor_base64"
        case payloadBase64 = "payload_base64"
        case chunkSizes = "chunk_sizes"
        case metadataCborBase64 = "metadata_cbor_base64"
        case metadataName = "metadata_name"
        case metadataDescription = "metadata_description"
        case documentFormat = "document_format"
        case offloaded
        case seed
        case startTime = "start_time"
        case cryptainerBase64 = "cryptainer_base64"
        case payloadCiphertextBase64 = "payload_ciphertext_base64"
        case flightboxFileHex = "flightbox_file_hex"
    }

    var testDescription: String { name }

    /// The interop profile name, the first component of the case name.
    var profileName: String { String(name.split(separator: "/").first ?? "") }

    var profileCbor: Data { Data(base64Encoded: profileCborBase64) ?? Data() }
    var payload: Data { Data(base64Encoded: payloadBase64) ?? Data() }
    var cryptainer: Data { Data(base64Encoded: cryptainerBase64) ?? Data() }
    var payloadCiphertext: Data { Data(base64Encoded: payloadCiphertextBase64) ?? Data() }
    var metadataCbor: Data? { metadataCborBase64.flatMap { Data(base64Encoded: $0) } }
    var flightboxFile: Data? { flightboxFileHex.flatMap { Data(hexadecimal: $0) } }

    var options: EncryptorOptions {
        EncryptorOptions(documentFormat: documentFormat == "cbor" ? .cbor : .extendedJson)
    }
}

/// A node of the metadata descriptions of the golden cases (ports/bindings/README.md).
indirect enum MetadataDescription: Decodable, Sendable {
    case node(type: String, value: String?, base64: String?, items: [MetadataDescription]?, entries: [Entry]?)

    struct Entry: Decodable, Sendable {
        let key: String
        let value: MetadataDescription
    }

    enum CodingKeys: String, CodingKey {
        case type, value, base64, items, entries
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        var value: String?
        if type == "boolean" {
            value = try container.decode(Bool.self, forKey: .value) ? "true" : "false"
        } else {
            value = try container.decodeIfPresent(String.self, forKey: .value)
        }
        self = .node(
            type: type,
            value: value,
            base64: try container.decodeIfPresent(String.self, forKey: .base64),
            items: try container.decodeIfPresent([MetadataDescription].self, forKey: .items),
            entries: try container.decodeIfPresent([Entry].self, forKey: .entries)
        )
    }

    struct UnknownNode: Error {
        let type: String
    }

    /// The metadata tree described.
    func metadataValue() throws -> MetadataValue {
        guard case let .node(type, value, base64, items, entries) = self else { throw UnknownNode(type: "?") }
        switch type {
        case "null":
            return .null
        case "boolean":
            return .boolean(value == "true")
        case "integer":
            return .integer(try #require(Int64(value ?? "")))
        case "text":
            return .text(try #require(value))
        case "bytes":
            return .bytes(try #require(Data(base64Encoded: base64 ?? "")))
        case "uuid":
            return .uuid(try #require(UUID(uuidString: value ?? "")))
        case "array":
            return .array(try (items ?? []).map { try $0.metadataValue() })
        case "map":
            var map: [String: MetadataValue] = [:]
            for entry in entries ?? [] {
                map[entry.key] = try entry.value.metadataValue()
            }
            return .map(map)
        default:
            throw UnknownNode(type: type)
        }
    }
}

/// A device profile sample of ports/reimplementations/rust/test_vectors/device_profile_samples.json.
struct DeviceProfileSample: Decodable, Sendable, CustomTestStringConvertible {
    let name: String
    let cbor: String
    let expectedStatus: String
    let alternativeStatus: String?
    let expectedLocation: String?

    enum CodingKeys: String, CodingKey {
        case name, cbor
        case expectedStatus = "expected_status"
        case alternativeStatus = "alternative_status"
        case expectedLocation = "expected_location"
    }

    var testDescription: String { name }

    var cborBytes: Data { Data(hexadecimal: cbor) ?? Data() }

    static let all: [DeviceProfileSample] = {
        do {
            return try JSONDecoder().decode(
                [DeviceProfileSample].self, from: Data(contentsOf: TestFixtures.deviceProfileSamplesFile)
            )
        } catch {
            Issue.record("cannot read \(TestFixtures.deviceProfileSamplesFile.path): \(error)")
            return []
        }
    }()
}

/// Encryptor creation with the deterministic generator and clock of the test drivers (test-support library).
func deterministicEncryptor(
    profile: DeviceProfile,
    metadata: CryptainerMetadata?,
    options: EncryptorOptions,
    payloadDestination: PayloadDestination?,
    seed: UInt64,
    startTime: UInt64 = UInt64(WA_FFI_TEST_DEFAULT_START_TIME)
) throws -> CryptainerEncryptor {
    try CryptainerEncryptor(
        profile: profile,
        metadata: metadata,
        options: options,
        payloadDestination: payloadDestination
    ) { profile, metadataCbor, metadataCborLength, hasMetadata, options, offloaded, encryptorOut, location, capacity in
        wa_ffi_test_encryptor_create_deterministic(
            profile, metadataCbor, metadataCborLength, hasMetadata, options, offloaded, seed, startTime,
            encryptorOut, location, capacity
        )
    }
}

/// Flightbox file encryptor creation with the deterministic generator and clock of the test drivers (test-support
/// library).
func deterministicFlightboxFileEncryptor(
    profile: DeviceProfile,
    metadata: CryptainerMetadata? = nil,
    options: EncryptorOptions = EncryptorOptions(),
    destination: FlightboxFileDestination,
    seed: UInt64,
    startTime: UInt64 = UInt64(WA_FFI_TEST_DEFAULT_START_TIME)
) throws -> CryptainerEncryptor {
    try CryptainerEncryptor(
        profile: profile,
        metadata: metadata,
        options: options,
        flightboxFileDestination: destination
    ) { profile, metadataCbor, metadataCborLength, hasMetadata, options, encryptorOut, head, headLength, location,
        capacity in
        wa_ffi_test_encryptor_create_flightbox_file_deterministic(
            profile, metadataCbor, metadataCborLength, hasMetadata, options, seed, startTime, encryptorOut, head,
            headLength, location, capacity
        )
    }
}

/// The label of a flightbox file, `D9 D9 F8 DA 57 41 43 53 43 42 4F 52` (section 2 of the format specification).
let flightboxFileLabel = Data([0xd9, 0xd9, 0xf8, 0xda, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4f, 0x52])

/// The content of a chunk item of a flightbox file (a CBOR byte string of definite length, in its shortest form),
/// nil for no bytes; an issue is recorded for anything else.
func chunkItemContent(_ bytes: Data) -> Data? {
    let bytes = Data(bytes)
    guard let initialByte = bytes.first else { return nil }
    guard initialByte >> 5 == 2 else {
        Issue.record("a chunk item starts with \(initialByte), not a byte string")
        return nil
    }
    let additionalInformation = Int(initialByte & 0x1f)
    var headerLength = 1
    var contentLength = additionalInformation
    if additionalInformation >= 24 {
        guard additionalInformation <= 27 else {
            Issue.record("a chunk item has the additional information \(additionalInformation)")
            return nil
        }
        headerLength = 1 + (1 << (additionalInformation - 24))
        guard bytes.count >= headerLength else {
            Issue.record("a chunk item of \(bytes.count) bytes has a header of \(headerLength) bytes")
            return nil
        }
        contentLength = bytes[1..<headerLength].reduce(0) { $0 << 8 | Int($1) }
        let shortestLimit = [24, 256, 65536, 1 << 32][additionalInformation - 24]
        #expect(contentLength >= shortestLimit, "the length of a chunk item is not in its shortest form")
    }
    #expect(contentLength > 0, "an empty chunk item")
    #expect(bytes.count == headerLength + contentLength, "a chunk call gives one whole chunk item")
    return bytes.count == headerLength + contentLength ? Data(bytes[headerLength...]) : nil
}

/// A thread-safe byte accumulator, for payload closures.
final class ByteCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var collected = Data()
    private var callCount = 0

    func append(_ bytes: Data) {
        lock.lock()
        defer { lock.unlock() }
        collected.append(bytes)
        callCount += 1
    }

    var bytes: Data {
        lock.lock()
        defer { lock.unlock() }
        return collected
    }

    var calls: Int {
        lock.lock()
        defer { lock.unlock() }
        return callCount
    }
}

extension Data {
    init?(hexadecimal: String) {
        let characters = Array(hexadecimal.utf8)
        guard characters.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(characters.count / 2)
        var index = 0
        while index < characters.count {
            guard let byte = UInt8(String(decoding: characters[index..<(index + 2)], as: UTF8.self), radix: 16) else {
                return nil
            }
            bytes.append(byte)
            index += 2
        }
        self.init(bytes)
    }

    var hexadecimal: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

/// Feed `payload` to `encryptor` in chunks of `chunkSize` bytes, all of it at once for 0.
func encryptInChunks(_ encryptor: CryptainerEncryptor, payload: Data, chunkSize: Int) throws {
    guard chunkSize > 0 else {
        try encryptor.encrypt(chunk: payload)
        return
    }
    var offset = payload.startIndex
    while offset < payload.endIndex {
        let end = Swift.min(offset + chunkSize, payload.endIndex)
        try encryptor.encrypt(chunk: payload[offset..<end])
        offset = end
    }
}
