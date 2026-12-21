// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import Testing
@testable import WAFlightbox

extension WAFlightboxTests {
    @Suite struct MetadataTests {
        @Test func goldenMetadataDescriptionsEncodeToTheGoldenBytes() throws {
            let casesWithMetadata = TestFixtures.goldenCases.filter { $0.metadataDescription != nil }
            #expect(!casesWithMetadata.isEmpty)
            for goldenCase in casesWithMetadata {
                let tree = try #require(goldenCase.metadataDescription).metadataValue()
                #expect(try CryptainerMetadata(tree).encodedBytes() == goldenCase.metadataCbor, "\(goldenCase.name)")
            }
        }

        @Test func interopSamplesWrittenAsLiteralsEncodeLikeWacryptolib() throws {
            let asciiCase = try #require(TestFixtures.goldenCases.first { $0.metadataName == "ascii" })
            let asciiBytes = try CryptainerMetadata(TestFixtures.asciiMetadataTree).encodedBytes()
            #expect(asciiBytes == asciiCase.metadataCbor)
            #expect(asciiBytes.hexadecimal == TestFixtures.asciiMetadataWaCborHex)
            let nonAsciiBytes = try CryptainerMetadata(TestFixtures.nonAsciiMetadataTree).encodedBytes()
            #expect(nonAsciiBytes.hexadecimal == TestFixtures.nonAsciiMetadataWaCborHex)
        }

        @Test func literalConformancesBuildTheTree() throws {
            let uuid = UUID()
            let metadata: CryptainerMetadata = [
                "device_id": "fb-07", "sequence": 42, "session": .uuid(uuid), "flag": true, "none": nil,
                "list": [1, "two", [3]], "nested": ["key": "value"],
            ]
            #expect(metadata == CryptainerMetadata(.map([
                "device_id": .text("fb-07"), "sequence": .integer(42), "session": .uuid(uuid), "flag": .boolean(true),
                "none": .null, "list": .array([.integer(1), .text("two"), .array([.integer(3)])]),
                "nested": .map(["key": .text("value")]),
            ])))
            // Of keys given twice, the last value is kept
            let duplicated: CryptainerMetadata = ["key": 1, "key": 2]
            #expect(duplicated == CryptainerMetadata(.map(["key": .integer(2)])))
            let duplicatedValue: MetadataValue = ["key": 1, "key": 2]
            #expect(duplicatedValue == .map(["key": .integer(2)]))
        }

        @Test func encoderWritesShortestHeadsAndSortedKeys() throws {
            let cases: [(MetadataValue, String)] = [
                (.integer(0), "00"), (.integer(23), "17"), (.integer(24), "1818"), (.integer(255), "18ff"),
                (.integer(256), "190100"), (.integer(65535), "19ffff"), (.integer(65536), "1a00010000"),
                (.integer(4_294_967_295), "1affffffff"), (.integer(4_294_967_296), "1b0000000100000000"),
                (.integer(Int64.max), "1b7fffffffffffffff"), (.integer(-1), "20"), (.integer(-24), "37"),
                (.integer(-25), "3818"), (.integer(-256), "38ff"), (.integer(-257), "390100"),
                (.integer(Int64.min), "3b7fffffffffffffff"), (.null, "f6"), (.boolean(false), "f4"),
                (.boolean(true), "f5"), (.text(""), "60"), (.text("a"), "6161"), (.bytes(Data()), "40"),
                (.bytes(Data(repeating: 1, count: 24)), "5818" + String(repeating: "01", count: 24)),
                (.array([]), "80"), (.map([:]), "a0"),
                (.uuid(try #require(UUID(uuidString: "00112233-4455-6677-8899-aabbccddeeff"))),
                 "d82550" + "00112233445566778899aabbccddeeff"),
                // Keys sorted by their encoded bytes: shorter first, then bytewise
                (.map(["bb": 1, "a": 2, "c": 3, "aa": 4]), "a4" + "616102" + "616303" + "62616104" + "62626201"),
                (.map(["\u{e9}": 1, "z": 2]), "a2" + "617a02" + "62c3a901"),
            ]
            for (value, expectedHexadecimal) in cases {
                #expect(try MetadataWaCborEncoder.encode(value).hexadecimal == expectedHexadecimal, "\(value)")
            }
        }

        @Test func keywordMapIsRefusedByTheNativeLayer() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(inline: profile, metadata: ["$uuid": "0123"])
            }
            #expect(error?.status == .decodingError)
            let nestedError = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(inline: profile, metadata: ["outer": ["$binary": "AA=="]])
            }
            #expect(nestedError?.status == .decodingError)
        }

        @Test func metadataGivenAsWaCborIsPassedUntouched() throws {
            let profile = try TestFixtures.singleLayerProfile()
            let bytes = try #require(Data(hexadecimal: TestFixtures.asciiMetadataWaCborHex))
            #expect(try CryptainerMetadata(waCbor: bytes).encodedBytes() == bytes)
            _ = try CryptainerEncryptor(inline: profile, metadata: CryptainerMetadata(waCbor: bytes))
            // Invalid WA-CBOR is refused by the native layer: a float, a truncated map, nothing
            for invalidHexadecimal in ["a1657261746966f93e00", "a2616101", ""] {
                let invalidBytes = try #require(Data(hexadecimal: invalidHexadecimal))
                #expect(throws: FlightboxError.self, "\(invalidHexadecimal)") {
                    try CryptainerEncryptor(inline: profile, metadata: CryptainerMetadata(waCbor: invalidBytes))
                }
            }
        }

        @Test func topLevelMetadataMustBeAMap() throws {
            let profile = try TestFixtures.singleLayerProfile()
            // An array is a WA-CBOR document, refused as metadata by the Rust library; a scalar is not a document
            let cases: [(MetadataValue, FlightboxStatus)] = [
                (.array([]), .invalidProfile), (.text("text"), .decodingError), (.integer(1), .decodingError),
                (.null, .decodingError),
            ]
            for (tree, status) in cases {
                let error = #expect(throws: FlightboxError.self, "\(tree)") {
                    try CryptainerEncryptor(inline: profile, metadata: CryptainerMetadata(tree))
                }
                #expect(error?.status == status, "\(tree)")
            }
        }

        /// `depth` nested maps, the innermost one empty.
        static func nestedMaps(depth: Int) -> MetadataValue {
            var value = MetadataValue.map([:])
            for _ in 1..<depth {
                value = .map(["k": value])
            }
            return value
        }

        @Test func nestingDeeperThanTheEncoderLimitIsRefusedBeforeAnyNativeCall() throws {
            #expect(throws: Never.self) { try MetadataWaCborEncoder.encode(Self.nestedMaps(depth: 64)) }
            let error = #expect(throws: FlightboxError.self) {
                try MetadataWaCborEncoder.encode(Self.nestedMaps(depth: 65))
            }
            #expect(error?.status == .nestingTooDeep)
            var deepArray = MetadataValue.array([])
            for _ in 0..<1000 {
                deepArray = .array([deepArray])
            }
            #expect(throws: FlightboxError(status: .nestingTooDeep)) {
                try CryptainerMetadata(.map(["deep": deepArray])).encodedBytes()
            }
        }

        @Test func nativeNestingLimitAppliesToMetadata() throws {
            let profile = try TestFixtures.singleLayerProfile()
            // The default CBOR nesting limit, 64, counted from the cryptainer, in which metadata is one level down
            _ = try CryptainerEncryptor(inline: profile, metadata: CryptainerMetadata(Self.nestedMaps(depth: 63)))
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(inline: profile, metadata: CryptainerMetadata(Self.nestedMaps(depth: 64)))
            }
            #expect(error?.status == .nestingTooDeep)
            // A profile loaded with a lower limit applies it to the metadata of its encryptors
            let cbor = try #require(TestFixtures.goldenCases.first).profileCbor
            let limitedProfile = try DeviceProfile(
                cbor: cbor,
                limits: EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 16, maxRsaModulusBits: 4096)
            )
            _ = try CryptainerEncryptor(inline: limitedProfile, metadata: CryptainerMetadata(Self.nestedMaps(depth: 15)))
            // Located from the metadata root: the innermost map, 15 levels down
            let location = Array(repeating: "k", count: 15).joined(separator: ".")
            #expect(throws: FlightboxError(status: .nestingTooDeep, location: location)) {
                try CryptainerEncryptor(inline: limitedProfile, metadata: CryptainerMetadata(Self.nestedMaps(depth: 16)))
            }
        }
    }
}
