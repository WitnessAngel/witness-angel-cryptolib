// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

/**
 * The exports shared by both variants of the main entry point, which differ only in the default module loader.
 *
 * @module
 */

export {
    CryptainerEncryptor,
    DeviceProfile,
    encryptPayloadInOneCall,
    type CryptainerLayout,
    type CryptainerSuffix,
    type FinishedCryptainer,
} from "./api.js";
export { FLIGHTBOX_VERSION, getBuildInformation, type BuildInformation } from "./build_information.js";
export {
    FLIGHTBOX_ERROR_KINDS,
    FlightboxError,
    type FlightboxErrorDetails,
    type FlightboxErrorKind,
    type FlightboxStatusName,
} from "./errors.js";
export { cryptainerFileName, flightboxFileName, normalizeCryptainerBasename } from "./file_names.js";
export { CryptainerMetadata, FlightboxUuid, type MetadataMap, type MetadataValue } from "./metadata.js";
export {
    DEFAULT_ENCRYPTOR_LIMITS,
    DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE,
    type DocumentFormat,
    type EncryptorLimits,
    type EncryptorOptions,
} from "./options.js";
export {
    FLIGHTBOX_FILE_SUFFIX,
    OFFLOADED_PAYLOAD_SUFFIX,
    TEMPORARY_FILE_SUFFIX,
    initializeSync as initFlightboxSync,
    isInitialized as isFlightboxInitialized,
    isTerminated as isFlightboxTerminated,
    type FlightboxModuleSource,
    type FlightboxSyncModuleSource,
} from "./runtime.js";
