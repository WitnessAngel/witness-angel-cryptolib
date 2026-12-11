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
    type CryptainerSuffix,
    type FinishedCryptainer,
} from "./api.js";
export {
    FLIGHTBOX_ERROR_KINDS,
    FlightboxError,
    type FlightboxErrorDetails,
    type FlightboxErrorKind,
    type FlightboxStatusName,
} from "./errors.js";
export { FlightboxUuid, type MetadataMap, type MetadataValue } from "./metadata.js";
export {
    DEFAULT_LIMITS,
    DEFAULT_PAYLOAD_PROCESSING_SLICE_SIZE,
    type CiphertextLocation,
    type DocumentFormat,
    type EncryptorOptions,
    type FlightboxLimits,
} from "./options.js";
export {
    OFFLOADED_PAYLOAD_SUFFIX,
    initializeSync as initFlightboxSync,
    isInitialized as isFlightboxInitialized,
    isTerminated as isFlightboxTerminated,
    type FlightboxModuleSource,
    type FlightboxSyncModuleSource,
} from "./runtime.js";
