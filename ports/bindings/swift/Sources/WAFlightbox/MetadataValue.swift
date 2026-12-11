// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

/// A value of a metadata tree (design D12): the types of the device profile sub-profile of WA-CBOR. Every rule on
/// metadata (a map at the top, Extended JSON keyword maps, nesting) is applied by the native layer when an encryptor
/// is created.
public indirect enum MetadataValue: Sendable, Equatable {
    case null
    case boolean(Bool)
    case integer(Int64)
    case text(String)
    case bytes(Data)
    case uuid(UUID)
    case array([MetadataValue])
    case map([String: MetadataValue])
}

extension MetadataValue: ExpressibleByNilLiteral {
    public init(nilLiteral: ()) {
        self = .null
    }
}

extension MetadataValue: ExpressibleByBooleanLiteral {
    public init(booleanLiteral value: Bool) {
        self = .boolean(value)
    }
}

extension MetadataValue: ExpressibleByIntegerLiteral {
    public init(integerLiteral value: Int64) {
        self = .integer(value)
    }
}

extension MetadataValue: ExpressibleByStringLiteral {
    public init(stringLiteral value: String) {
        self = .text(value)
    }
}

extension MetadataValue: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: MetadataValue...) {
        self = .array(elements)
    }
}

extension MetadataValue: ExpressibleByDictionaryLiteral {
    /// A map; of keys given twice, the last value is kept (a Swift dictionary literal would trap).
    public init(dictionaryLiteral elements: (String, MetadataValue)...) {
        self = .map(Dictionary(elements, uniquingKeysWith: { _, last in last }))
    }
}

/// The metadata of a cryptainer: a metadata tree, encoded here to deterministic WA-CBOR, or WA-CBOR bytes given as
/// they are. A dictionary literal gives a map tree.
public struct CryptainerMetadata: Sendable, Equatable, ExpressibleByDictionaryLiteral {
    enum Content: Sendable, Equatable {
        case tree(MetadataValue)
        case waCbor(Data)
    }

    let content: Content

    /// Metadata of a tree, normally a map.
    public init(_ tree: MetadataValue) {
        content = .tree(tree)
    }

    /// Metadata of its WA-CBOR encoding, passed to the native layer untouched.
    public init(waCbor: Data) {
        content = .waCbor(waCbor)
    }

    /// A map tree; of keys given twice, the last value is kept.
    public init(dictionaryLiteral elements: (String, MetadataValue)...) {
        content = .tree(.map(Dictionary(elements, uniquingKeysWith: { _, last in last })))
    }

    /// The WA-CBOR bytes given to the native layer.
    func encodedBytes() throws -> Data {
        switch content {
        case .tree(let tree):
            return try MetadataWaCborEncoder.encode(tree)
        case .waCbor(let bytes):
            return bytes
        }
    }
}

/// The deterministic WA-CBOR encoder of metadata trees, byte-identical to wacryptolib's `dump_to_cbor_bytes`:
/// shortest heads, definite lengths, map keys sorted by their encoded bytes, UUIDs as tag 37 around a 16-byte string.
enum MetadataWaCborEncoder {
    /// The largest number of nested arrays and maps, that of the native layer's largest CBOR nesting limit; deeper
    /// trees are refused with the nesting-too-deep error before any native call.
    static let maximumContainerNestingDepth = 64

    private static let majorTypeUnsigned: UInt8 = 0
    private static let majorTypeNegative: UInt8 = 1
    private static let majorTypeBytes: UInt8 = 2
    private static let majorTypeText: UInt8 = 3
    private static let majorTypeArray: UInt8 = 4
    private static let majorTypeMap: UInt8 = 5
    private static let majorTypeTag: UInt8 = 6
    private static let uuidTag: UInt64 = 37
    private static let falseByte: UInt8 = 0xf4
    private static let trueByte: UInt8 = 0xf5
    private static let nullByte: UInt8 = 0xf6

    static func encode(_ value: MetadataValue) throws -> Data {
        var output: [UInt8] = []
        try append(value, containerDepth: 0, to: &output)
        return Data(output)
    }

    private static func appendHead(majorType: UInt8, argument: UInt64, to output: inout [UInt8]) {
        let initialByte = majorType << 5
        let argumentByteCount: Int
        switch argument {
        case 0..<24:
            output.append(initialByte | UInt8(truncatingIfNeeded: argument))
            return
        case 24...0xff:
            output.append(initialByte | 24)
            argumentByteCount = 1
        case 0x100...0xffff:
            output.append(initialByte | 25)
            argumentByteCount = 2
        case 0x1_0000...0xffff_ffff:
            output.append(initialByte | 26)
            argumentByteCount = 4
        default:
            output.append(initialByte | 27)
            argumentByteCount = 8
        }
        for byteIndex in (0..<argumentByteCount).reversed() {
            output.append(UInt8(truncatingIfNeeded: argument >> (8 * UInt64(byteIndex))))
        }
    }

    private static func appendString(majorType: UInt8, content: some Collection<UInt8>, to output: inout [UInt8]) {
        appendHead(majorType: majorType, argument: UInt64(content.count), to: &output)
        output.append(contentsOf: content)
    }

    private static func append(_ value: MetadataValue, containerDepth: Int, to output: inout [UInt8]) throws {
        switch value {
        case .null:
            output.append(nullByte)
        case .boolean(let boolean):
            output.append(boolean ? trueByte : falseByte)
        case .integer(let integer):
            if integer >= 0 {
                appendHead(majorType: majorTypeUnsigned, argument: UInt64(integer), to: &output)
            } else {
                // -1 - integer, which is the bitwise complement, without overflow for Int64.min
                appendHead(majorType: majorTypeNegative, argument: UInt64(bitPattern: ~integer), to: &output)
            }
        case .text(let text):
            appendString(majorType: majorTypeText, content: text.utf8, to: &output)
        case .bytes(let bytes):
            appendString(majorType: majorTypeBytes, content: bytes, to: &output)
        case .uuid(let uuid):
            appendHead(majorType: majorTypeTag, argument: uuidTag, to: &output)
            let uuidBytes = withUnsafeBytes(of: uuid.uuid) { Array($0) }
            appendString(majorType: majorTypeBytes, content: uuidBytes, to: &output)
        case .array(let items):
            let itemDepth = try nestedDepth(containerDepth)
            appendHead(majorType: majorTypeArray, argument: UInt64(items.count), to: &output)
            for item in items {
                try append(item, containerDepth: itemDepth, to: &output)
            }
        case .map(let entries):
            let entryDepth = try nestedDepth(containerDepth)
            var encodedEntries: [(key: [UInt8], value: MetadataValue)] = entries.map { key, value in
                var encodedKey: [UInt8] = []
                appendString(majorType: majorTypeText, content: key.utf8, to: &encodedKey)
                return (encodedKey, value)
            }
            encodedEntries.sort { $0.key.lexicographicallyPrecedes($1.key) }
            appendHead(majorType: majorTypeMap, argument: UInt64(encodedEntries.count), to: &output)
            for entry in encodedEntries {
                output.append(contentsOf: entry.key)
                try append(entry.value, containerDepth: entryDepth, to: &output)
            }
        }
    }

    /// The depth of the items of a container opened at `containerDepth`, or the nesting-too-deep error.
    private static func nestedDepth(_ containerDepth: Int) throws -> Int {
        guard containerDepth < maximumContainerNestingDepth else {
            throw FlightboxError(status: .nestingTooDeep)
        }
        return containerDepth + 1
    }
}
