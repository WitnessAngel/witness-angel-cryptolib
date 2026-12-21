// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

import CWAFlightboxFFI
import Foundation
import Testing
@testable import WAFlightbox

extension WAFlightboxTests {
    @Suite struct StatusTests {
        static let expectedStatuses: [(FlightboxStatus, Int32, String)] = [
            (.invalidArgument, WA_FFI_STATUS_INVALID_ARGUMENT, "WA_STATUS_INVALID_ARGUMENT"),
            (.unsupportedFormat, WA_FFI_STATUS_UNSUPPORTED_FORMAT, "WA_STATUS_UNSUPPORTED_FORMAT"),
            (.decodingError, WA_FFI_STATUS_DECODING_ERROR, "WA_STATUS_DECODING_ERROR"),
            (.invalidProfile, WA_FFI_STATUS_INVALID_PROFILE, "WA_STATUS_INVALID_PROFILE"),
            (.unsupportedType, WA_FFI_STATUS_UNSUPPORTED_TYPE, "WA_STATUS_UNSUPPORTED_TYPE"),
            (.unsupportedFeature, WA_FFI_STATUS_UNSUPPORTED_FEATURE, "WA_STATUS_UNSUPPORTED_FEATURE"),
            (.unsupportedSignature, WA_FFI_STATUS_UNSUPPORTED_SIGNATURE, "WA_STATUS_UNSUPPORTED_SIGNATURE"),
            (.unsupportedAlgorithm, WA_FFI_STATUS_UNSUPPORTED_ALGORITHM, "WA_STATUS_UNSUPPORTED_ALGORITHM"),
            (.missingPublicKey, WA_FFI_STATUS_MISSING_PUBLIC_KEY, "WA_STATUS_MISSING_PUBLIC_KEY"),
            (.keyConstraintViolation, WA_FFI_STATUS_KEY_CONSTRAINT_VIOLATION, "WA_STATUS_KEY_CONSTRAINT_VIOLATION"),
            (.nestingTooDeep, WA_FFI_STATUS_NESTING_TOO_DEEP, "WA_STATUS_NESTING_TOO_DEEP"),
            (.outOfMemory, WA_FFI_STATUS_OUT_OF_MEMORY, "WA_STATUS_OUT_OF_MEMORY"),
            (.randomnessFailure, WA_FFI_STATUS_RANDOMNESS_FAILURE, "WA_STATUS_RANDOMNESS_FAILURE"),
            (.cryptoBackendFailure, WA_FFI_STATUS_CRYPTO_BACKEND_FAILURE, "WA_STATUS_CRYPTO_BACKEND_FAILURE"),
            (.sinkWriteFailure, WA_FFI_STATUS_SINK_WRITE_FAILURE, "WA_STATUS_SINK_WRITE_FAILURE"),
            (.wrongState, WA_FFI_STATUS_WRONG_STATE, "WA_STATUS_WRONG_STATE"),
            (.internalError, WA_FFI_STATUS_INTERNAL_ERROR, "WA_STATUS_INTERNAL_ERROR"),
        ]

        @Test func statusValuesNamesAndDescriptionsAreThoseOfTheNativeLayer() {
            #expect(FlightboxStatus.allCases.count == Self.expectedStatuses.count)
            for (status, nativeValue, name) in Self.expectedStatuses {
                #expect(status.rawValue == nativeValue)
                #expect(status.statusName == name)
                #expect(!status.statusDescription.isEmpty)
                #expect(status.statusDescription == String(cString: wa_ffi_status_description(nativeValue)))
                let error = FlightboxError(status: status, location: "here")
                #expect(error.statusName == name)
                #expect(error.description == "\(name): \(status.statusDescription) (at here)")
                #expect(error.errorDescription == error.description)
                #expect(FlightboxError(status: status).description == "\(name): \(status.statusDescription)")
            }
            // The native layer has no status beyond these
            #expect(wa_ffi_status_name(Int32(FlightboxStatus.allCases.count + 1)) == nil)
            #expect(FlightboxError(nativeStatus: 99).status == .internalError)
            #expect(String(cString: wa_ffi_status_name(WA_FFI_STATUS_OK)) == "WA_STATUS_OK")
        }

        @Test func errorTextsHaveTheLayoutOfEveryImplementation() throws {
            let sample = try #require(DeviceProfileSample.all.first { $0.name == "format_version_2" })
            let error = #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: sample.cborBytes) }
            let description = FlightboxStatus.unsupportedFormat.statusDescription
            let expectedText = "WA_STATUS_UNSUPPORTED_FORMAT: \(description) (at device_profile_format)"
            #expect(error?.description == expectedText)
            #expect(error?.errorDescription == expectedText)
            #expect(error?.localizedDescription == expectedText)
            let thrownError = try #require(error)
            #expect("\(thrownError)" == expectedText)
            #expect(FlightboxError(status: .wrongState).description
                == "WA_STATUS_WRONG_STATE: \(FlightboxStatus.wrongState.statusDescription)")
        }

        @Test func buildInformationIsThatOfTheTestSupportLibrary() throws {
            let information = try JSONSerialization.jsonObject(
                with: Data(String(cString: wa_ffi_build_information()).utf8)
            )
            let fields = try #require(information as? [String: Any])
            #expect(fields["test_support"] as? Bool == true)

            let buildInformation = FlightboxLibrary.buildInformation
            #expect(buildInformation.implementation == "swift")
            #expect(buildInformation.version == FlightboxLibrary.version)
            #expect(buildInformation.nativeLibraryVersion == fields["native_library_version"] as? String)
            #expect(!buildInformation.nativeLibraryVersion.isEmpty)
            #expect(buildInformation.backend == "RUSTCRYPTO")
            #expect(buildInformation.documentFormats == [.extendedJson, .cbor])
            #expect(buildInformation.testSupport)
            #expect(FlightboxLibrary.buildInformation == buildInformation)
        }

        @Test func versionIsTheOneStatedInTheReadme() throws {
            let readmeFile = TestFixtures.repositoryDirectory.appendingPathComponent("ports/bindings/swift/README.md")
            let readme = try String(contentsOf: readmeFile, encoding: .utf8)
            let prefix = "Library version: `"
            let versionLines = readme.components(separatedBy: "\n").filter { $0.hasPrefix(prefix) }
            #expect(versionLines.count == 1)
            let versionLine = try #require(versionLines.first)
            let statedVersion = versionLine.dropFirst(prefix.count).prefix { $0 != "`" }
            #expect(String(statedVersion) == FlightboxLibrary.version)
            #expect(FlightboxLibrary.version.split(separator: ".").count == 3)
        }
    }

    @Suite struct DeviceProfileTests {
        @Test func unknownProfileFormatGivesTheUnsupportedFormatStatus() throws {
            let sample = try #require(DeviceProfileSample.all.first { $0.name == "format_version_2" })
            let error = #expect(throws: FlightboxError.self) {
                try DeviceProfile(cbor: sample.cborBytes)
            }
            #expect(error?.status == .unsupportedFormat)
            #expect(error?.statusName == "WA_STATUS_UNSUPPORTED_FORMAT")
            #expect(error?.location == "device_profile_format")
            #expect(error?.localizedDescription.contains("WA_STATUS_UNSUPPORTED_FORMAT") == true)
        }

        @Test func everyDeviceProfileSampleGivesItsStatusAndLocation() throws {
            let samples = DeviceProfileSample.all
            #expect(samples.count == 148)
            for sample in samples {
                let expectedStatuses = [sample.expectedStatus, sample.alternativeStatus].compactMap { $0 }
                do {
                    _ = try DeviceProfile(cbor: sample.cborBytes)
                    #expect(expectedStatuses.contains("WA_STATUS_OK"), "\(sample.name) loaded")
                } catch let error as FlightboxError {
                    #expect(expectedStatuses.contains(error.statusName), "\(sample.name): \(error)")
                    if let expectedLocation = sample.expectedLocation, error.statusName == sample.expectedStatus {
                        #expect(error.location == expectedLocation, "\(sample.name)")
                    }
                }
            }
        }

        @Test func profilesAreReadFromAnyContiguousBytesInPlace() throws {
            let cbor = try #require(TestFixtures.goldenCases.first).profileCbor
            _ = try DeviceProfile(cbor: cbor)
            _ = try DeviceProfile(cbor: [UInt8](cbor))
            var prefixed = Data([0xff, 0xff, 0xff])
            prefixed.append(cbor)
            _ = try DeviceProfile(cbor: prefixed[3...])
            try cbor.withUnsafeBytes { bytes in
                _ = try DeviceProfile(cbor: bytes)
            }
            #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: prefixed) }
        }

        @Test func emptyAndTruncatedProfilesAreRefused() throws {
            let cbor = try #require(TestFixtures.goldenCases.first).profileCbor
            #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: Data()) }
            let error = #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: cbor.prefix(cbor.count / 2)) }
            #expect(error?.status == .decodingError)
        }

        @Test func profilesAreReleasedByDeinit() throws {
            let before = TestFixtures.liveHandleCounts
            var profile: DeviceProfile? = try TestFixtures.singleLayerProfile()
            #expect(TestFixtures.liveHandleCounts.profiles == before.profiles + 1)
            // An encryptor does not need its profile once created
            let encryptor = try CryptainerEncryptor(inline: try #require(profile))
            profile = nil
            #expect(TestFixtures.liveHandleCounts.profiles == before.profiles)
            try encryptor.encrypt(chunk: Data("payload".utf8))
            _ = try encryptor.finalizeCryptainer()
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func closedProfilesRefuseNewEncryptors() throws {
            let before = TestFixtures.liveHandleCounts
            let profile = try TestFixtures.singleLayerProfile()
            let earlierEncryptor = try CryptainerEncryptor(inline: profile)
            #expect(TestFixtures.liveHandleCounts.profiles == before.profiles + 1)
            profile.close()
            #expect(TestFixtures.liveHandleCounts.profiles == before.profiles)
            profile.close()
            #expect(profile.limits == EncryptorLimits())

            let wrongState = FlightboxError(status: .wrongState)
            #expect(throws: wrongState) { try CryptainerEncryptor(inline: profile) }
            #expect(throws: wrongState) { try CryptainerEncryptor(offloaded: profile) { _ in } }
            let directory = try TestFixtures.makeTemporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let payloadFile = directory.appendingPathComponent("payload")
            #expect(FileManager.default.createFile(atPath: payloadFile.path, contents: nil))
            let payloadHandle = try FileHandle(forWritingTo: payloadFile)
            defer { try? payloadHandle.close() }
            #expect(throws: wrongState) { try CryptainerEncryptor(offloaded: profile, payloadFileHandle: payloadHandle) }
            #expect(throws: wrongState) {
                try CryptainerEncryptor.encryptPayloadInOneCall(profile: profile, payload: Data(count: 10))
            }
            #expect(throws: wrongState) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, layout: .offloaded, directory: directory, basename: "clip"
                ) { nil }
            }
            // A flightbox file encryptor writes nothing then
            let writeCount = ByteCollector()
            #expect(throws: wrongState) {
                try CryptainerEncryptor(flightboxFile: profile, write: { writeCount.append($0) }, commit: {})
            }
            #expect(writeCount.calls == 0)
            #expect(throws: wrongState) {
                try CryptainerFiles.encryptToFiles(
                    profile: profile, layout: .flightboxFile, directory: directory, basename: "clip"
                ) { nil }
            }
            #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["payload"])

            // An encryptor created before the close is not affected
            try earlierEncryptor.encrypt(chunk: Data("payload".utf8))
            _ = try earlierEncryptor.finalizeCryptainer()
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func profileClosedDuringACreationIsReleasedAfterIt() throws {
            let before = TestFixtures.liveHandleCounts
            let profile = try TestFixtures.singleLayerProfile()
            let encryptor = try CryptainerEncryptor(
                profile: profile, metadata: nil, options: EncryptorOptions(), payloadDestination: nil
            ) { nativeProfile, metadataCbor, metadataCborLength, hasMetadata, options, offloaded, encryptorOut,
                location, capacity in
                // As a close() from another thread during the native call: the native profile stays alive
                profile.close()
                #expect(TestFixtures.liveHandleCounts.profiles == before.profiles + 1)
                return wa_ffi_encryptor_create(
                    nativeProfile, metadataCbor, metadataCborLength, hasMetadata, options, offloaded, encryptorOut,
                    location, capacity
                )
            }
            #expect(TestFixtures.liveHandleCounts.profiles == before.profiles)
            #expect(throws: FlightboxError(status: .wrongState)) { try CryptainerEncryptor(inline: profile) }
            _ = try encryptor.finalizeCryptainer()
            #expect(TestFixtures.liveHandleCounts == before)
        }

        @Test func profilesAreClosedConcurrentlyWithCreations() async throws {
            let before = TestFixtures.liveHandleCounts
            let profile = try TestFixtures.singleLayerProfile()
            await withTaskGroup(of: Void.self) { group in
                for index in 0..<16 {
                    group.addTask {
                        if index == 8 {
                            profile.close()
                        }
                        // Either created from the open profile, or refused with the wrong-state error
                        do {
                            _ = try CryptainerEncryptor.encryptPayloadInOneCall(
                                profile: profile, payload: Data(count: 100)
                            )
                        } catch let error as FlightboxError {
                            #expect(error.status == .wrongState)
                        } catch {
                            Issue.record("unexpected error \(error)")
                        }
                    }
                }
            }
            #expect(throws: FlightboxError(status: .wrongState)) { try CryptainerEncryptor(inline: profile) }
            #expect(TestFixtures.liveHandleCounts == before)
        }
    }

    @Suite struct LimitsAndOptionsTests {
        @Test func defaultsAreThoseOfTheNativeLayer() {
            let limits = EncryptorLimits()
            #expect(limits.maxKeyCipherNestingDepth == 8)
            #expect(limits.maxCborNestingDepth == 64)
            #expect(limits.maxRsaModulusBits == 4096)
            let nativeLimits = wa_ffi_default_encryptor_limits()
            #expect(UInt32(limits.maxKeyCipherNestingDepth) == nativeLimits.max_key_cipher_nesting_depth)
            #expect(UInt32(limits.maxCborNestingDepth) == nativeLimits.max_cbor_nesting_depth)
            #expect(UInt32(limits.maxRsaModulusBits) == nativeLimits.max_rsa_modulus_bits)
            let options = EncryptorOptions()
            #expect(options.documentFormat == .extendedJson)
            #expect(options.payloadProcessingSliceSize == 4096)
            #expect(options == EncryptorOptions(documentFormat: .extendedJson))
            let nativeOptions = wa_ffi_default_encryptor_options()
            #expect(options.documentFormat.rawValue == nativeOptions.document_format)
            #expect(UInt32(options.payloadProcessingSliceSize) == nativeOptions.payload_processing_slice_size)
        }

        @Test func suffixesAreThoseOfTheNativeLayer() {
            #expect(DocumentFormat.extendedJson.cryptainerSuffix == ".crypt.json")
            #expect(DocumentFormat.cbor.cryptainerSuffix == ".crypt.cbor")
            #expect(offloadedPayloadSuffix == ".payload")
        }

        @Test func limitsOutOfRangeAreRefusedByTheNativeLayer() throws {
            let cbor = try #require(TestFixtures.goldenCases.first).profileCbor
            let invalidLimits = [
                EncryptorLimits(maxKeyCipherNestingDepth: 0, maxCborNestingDepth: 64, maxRsaModulusBits: 4096),
                EncryptorLimits(maxKeyCipherNestingDepth: 65, maxCborNestingDepth: 64, maxRsaModulusBits: 4096),
                EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 7, maxRsaModulusBits: 4096),
                EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 65, maxRsaModulusBits: 4096),
                EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 2047),
                EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 8200),
            ]
            for limits in invalidLimits {
                let error = #expect(throws: FlightboxError.self, "\(limits)") {
                    try DeviceProfile(cbor: cbor, limits: limits)
                }
                #expect(error?.status == .invalidArgument, "\(limits)")
            }
            // Values that do not fit in 32 bits are refused before any native call
            for limits in [
                EncryptorLimits(maxKeyCipherNestingDepth: -1, maxCborNestingDepth: 64, maxRsaModulusBits: 4096),
                EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 1 << 33),
            ] {
                let error = #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: cbor, limits: limits) }
                #expect(error?.status == .invalidArgument)
            }
            let extremeLimits = EncryptorLimits(maxKeyCipherNestingDepth: 1, maxCborNestingDepth: 8,
                                                maxRsaModulusBits: 8192)
            let profile = try DeviceProfile(cbor: cbor, limits: extremeLimits)
            #expect(profile.limits == extremeLimits)
        }

        @Test func lowRsaModulusLimitRefusesTheProfile() throws {
            let sample = try #require(DeviceProfileSample.all.first { $0.name == "rsa_4096_bits" })
            _ = try DeviceProfile(cbor: sample.cborBytes)
            let limits = EncryptorLimits(maxKeyCipherNestingDepth: 8, maxCborNestingDepth: 64, maxRsaModulusBits: 2048)
            let error = #expect(throws: FlightboxError.self) { try DeviceProfile(cbor: sample.cborBytes, limits: limits) }
            #expect(error?.status == .keyConstraintViolation)
            #expect(error?.location == "trustee_public_keys[0]")
        }

        @Test func invalidSliceSizesAreRefused() throws {
            let profile = try TestFixtures.singleLayerProfile()
            for sliceSize in [0, 8, 17, 4100] {
                let error = #expect(throws: FlightboxError.self, "\(sliceSize)") {
                    try CryptainerEncryptor(
                        inline: profile,
                        options: EncryptorOptions(documentFormat: .cbor, payloadProcessingSliceSize: sliceSize)
                    )
                }
                #expect(error?.status == .invalidArgument, "\(sliceSize)")
            }
            let error = #expect(throws: FlightboxError.self) {
                try CryptainerEncryptor(
                    inline: profile, options: EncryptorOptions(documentFormat: .cbor, payloadProcessingSliceSize: -16)
                )
            }
            #expect(error?.status == .invalidArgument)
            _ = try CryptainerEncryptor(
                inline: profile, options: EncryptorOptions(documentFormat: .cbor, payloadProcessingSliceSize: 16)
            )
        }
    }
}
