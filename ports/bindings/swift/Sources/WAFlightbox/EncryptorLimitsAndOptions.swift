// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI

/// The limits of profile loading and of metadata decoding. `init()` gives the defaults of the native layer (8, 64,
/// 4096); the native layer checks the ranges when a profile is loaded, this layer only that each value fits in
/// 32 bits.
public struct EncryptorLimits: Sendable, Equatable {
    /// Key cipher nesting depth, 1 to 64.
    public var maxKeyCipherNestingDepth: Int
    /// CBOR item nesting depth, 8 to 64, for profiles and metadata.
    public var maxCborNestingDepth: Int
    /// Largest RSA modulus in bits, a multiple of 8 from 2048 to 8192.
    public var maxRsaModulusBits: Int

    /// The defaults of the native layer.
    public init() {
        let defaults = wa_ffi_default_encryptor_limits()
        self.init(
            maxKeyCipherNestingDepth: Int(defaults.max_key_cipher_nesting_depth),
            maxCborNestingDepth: Int(defaults.max_cbor_nesting_depth),
            maxRsaModulusBits: Int(defaults.max_rsa_modulus_bits)
        )
    }

    public init(maxKeyCipherNestingDepth: Int, maxCborNestingDepth: Int, maxRsaModulusBits: Int) {
        self.maxKeyCipherNestingDepth = maxKeyCipherNestingDepth
        self.maxCborNestingDepth = maxCborNestingDepth
        self.maxRsaModulusBits = maxRsaModulusBits
    }

    func nativeLimits() throws -> wa_ffi_encryptor_limits_t {
        wa_ffi_encryptor_limits_t(
            max_key_cipher_nesting_depth: try nativeValue(maxKeyCipherNestingDepth),
            max_cbor_nesting_depth: try nativeValue(maxCborNestingDepth),
            max_rsa_modulus_bits: try nativeValue(maxRsaModulusBits)
        )
    }
}

/// The document format of a cryptainer.
public enum DocumentFormat: UInt32, Sendable, CaseIterable {
    /// Relaxed Extended JSON, `.crypt.json`, the default of the native layer.
    case extendedJson = 1
    /// WA-CBOR, `.crypt.cbor`.
    case cbor = 2

    /// The lowercase cryptainer file suffix of the format, `.crypt.json` or `.crypt.cbor`.
    public var cryptainerSuffix: String {
        stringOfNativeLibrary(wa_ffi_document_format_cryptainer_suffix(rawValue))
    }
}

/// The suffix appended to a cryptainer file name to name its offloaded payload file, `.payload`.
public let offloadedPayloadSuffix: String = stringOfNativeLibrary(wa_ffi_offloaded_payload_suffix())

/// The suffix of a flightbox file name, `.flightbox` (`docs/specifications/flightbox_file_format.md`).
public let flightboxFileSuffix: String = stringOfNativeLibrary(wa_ffi_flightbox_file_suffix())

/// The suffix appended to the name of a flightbox file to name the file while it is written, `~`: the file is renamed
/// to its final name once complete and committed (section 5.1 of the flightbox file format specification).
public let temporaryFileSuffix: String = stringOfNativeLibrary(wa_ffi_temporary_file_suffix())

/// The options of an encryptor. `init()` gives the defaults of the native layer (Extended JSON, 4096), which checks
/// the slice size when an encryptor is created.
public struct EncryptorOptions: Sendable, Equatable {
    /// The document format of the cryptainer.
    public var documentFormat: DocumentFormat
    /// Size of the internal processing slices, a multiple of 16 of at least 16.
    public var payloadProcessingSliceSize: Int

    /// The defaults of the native layer.
    public init() {
        let defaults = wa_ffi_default_encryptor_options()
        self.init(
            // The native default is one of the two codes; Extended JSON is also its value
            documentFormat: DocumentFormat(rawValue: defaults.document_format) ?? .extendedJson,
            payloadProcessingSliceSize: Int(defaults.payload_processing_slice_size)
        )
    }

    public init(documentFormat: DocumentFormat, payloadProcessingSliceSize: Int = 4096) {
        self.documentFormat = documentFormat
        self.payloadProcessingSliceSize = payloadProcessingSliceSize
    }

    func nativeOptions() throws -> wa_ffi_encryptor_options_t {
        wa_ffi_encryptor_options_t(
            document_format: documentFormat.rawValue,
            payload_processing_slice_size: try nativeValue(payloadProcessingSliceSize)
        )
    }
}

/// A value as the native layer takes it, or the invalid-argument error when it does not fit in 32 unsigned bits.
private func nativeValue(_ value: Int) throws -> UInt32 {
    guard let nativeValue = UInt32(exactly: value) else {
        throw FlightboxError(status: .invalidArgument)
    }
    return nativeValue
}
