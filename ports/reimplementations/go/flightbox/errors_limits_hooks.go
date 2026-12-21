// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

// The error model, the limits, the platform hooks and the document formats, defined in an internal package that
// every layer of the library shares (design D2), and re-exported here.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// ErrorKind is the category of an error, named after the status codes of the C library (see
// [ErrorKind.StatusName]). An ErrorKind is itself an error, so that errors.Is(err, ErrMissingPublicKey) tests the
// kind of any error of the library.
type ErrorKind = common.ErrorKind

// Error is the error type of the library: its Kind, the Location of the fault in a device profile or in metadata
// when known (such as "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]"), and the underlying error of a
// writer or a hook, returned by Unwrap. Error messages never contain secret bytes.
type Error = common.Error

// The error kinds, in the order of the C status codes.
const (
	// ErrInvalidArgument: an argument is invalid (options, sizes).
	ErrInvalidArgument = common.ErrInvalidArgument
	// ErrUnsupportedFormat: the device profile format string is missing or unknown.
	ErrUnsupportedFormat = common.ErrUnsupportedFormat
	// ErrDecodingError: the bytes are not WA-CBOR.
	ErrDecodingError = common.ErrDecodingError
	// ErrInvalidProfile: the device profile, its cryptoconf or the cryptainer metadata break a rule.
	ErrInvalidProfile = common.ErrInvalidProfile
	// ErrUnsupportedType: a WA-CBOR item or a Go value outside the supported types (floats, datetimes...).
	ErrUnsupportedType = common.ErrUnsupportedType
	// ErrUnsupportedFeature: cryptainer creation in FIPS 140-only mode (GODEBUG=fips140=only).
	ErrUnsupportedFeature = common.ErrUnsupportedFeature
	// ErrUnsupportedSignature: the cryptoconf asks for signatures, which this encryptor does not make.
	ErrUnsupportedSignature = common.ErrUnsupportedSignature
	// ErrUnsupportedAlgorithm: an algorithm that this encryptor does not have.
	ErrUnsupportedAlgorithm = common.ErrUnsupportedAlgorithm
	// ErrMissingPublicKey: no trustee public key entry matches an asymmetric key cipher layer.
	ErrMissingPublicKey = common.ErrMissingPublicKey
	// ErrKeyConstraintViolation: a trustee public key breaks its sanity constraints.
	ErrKeyConstraintViolation = common.ErrKeyConstraintViolation
	// ErrNestingTooDeep: CBOR items, metadata or key cipher layers nested beyond the limits.
	ErrNestingTooDeep = common.ErrNestingTooDeep
	// ErrOutOfMemory: an inline ciphertext would exceed EncryptorOptions.MaxInlineCiphertextSize, or metadata
	// would have more than MaxMetadataNodeCount nodes.
	ErrOutOfMemory = common.ErrOutOfMemory
	// ErrRandomnessFailure: the random hook failed.
	ErrRandomnessFailure = common.ErrRandomnessFailure
	// ErrCryptoBackendFailure: a cryptographic function of the standard library or of a dependency failed.
	ErrCryptoBackendFailure = common.ErrCryptoBackendFailure
	// ErrSinkWriteFailure: a writer failed; the Error wraps its error.
	ErrSinkWriteFailure = common.ErrSinkWriteFailure
	// ErrWrongState: a call on an encryptor that is finalized, closed or failed.
	ErrWrongState = common.ErrWrongState
	// ErrInternalError: a bug in the library.
	ErrInternalError = common.ErrInternalError
)

// EncryptorLimits are applied when device profiles and metadata are loaded; the zero value has the default limits.
type EncryptorLimits = common.EncryptorLimits

// DefaultEncryptorLimits returns the limits of the C library: a key cipher nesting depth of 8, a CBOR nesting depth
// of 64 and RSA moduli of at most 4096 bits.
func DefaultEncryptorLimits() EncryptorLimits {
	return common.DefaultEncryptorLimits()
}

// NewEncryptorLimits returns the given limits, or the invalid-argument error unless the key cipher nesting depth is
// in 1..64, the CBOR nesting depth in 8..64 (WA-CBOR documents never nest deeper than 64) and the RSA modulus size a
// multiple of 8 in 2048..8192.
func NewEncryptorLimits(maxKeyCipherNestingDepth, maxCBORNestingDepth, maxRSAModulusBits int) (EncryptorLimits,
	error) {
	return common.NewEncryptorLimits(maxKeyCipherNestingDepth, maxCBORNestingDepth, maxRSAModulusBits)
}

// PlatformHooks provide the randomness and the clock of an encryptor; they are only called by the creation
// functions ([NewInlineEncryptor], [NewOffloadedEncryptor] and [NewFlightboxFileEncryptor]).
// Custom random hooks must be cryptographically secure: a predictable generator makes every cryptainer
// decryptable by anyone. A draw of 16 bytes or more that comes back all zero (as from a hook returning nil without
// writing) is refused with [ErrRandomnessFailure].
type PlatformHooks = common.PlatformHooks

// SystemHooks are the default platform hooks: crypto/rand and the system clock. crypto/rand.Read never returns an
// error (the Go runtime terminates the program if the operating system's generator fails), so these hooks never
// report a randomness failure.
type SystemHooks = common.SystemHooks

// DocumentFormat is the document format of a cryptainer, which also governs every structure serialized then
// encrypted inside it.
type DocumentFormat = common.DocumentFormat

// The document formats.
const (
	// FormatExtendedJSON is relaxed Extended JSON, the default.
	FormatExtendedJSON = common.FormatExtendedJSON
	// FormatCBOR is WA-CBOR.
	FormatCBOR = common.FormatCBOR
)

// OffloadedPayloadSuffix is appended to a cryptainer file name to name its offloaded payload file, as wacryptolib
// expects: "rec.crypt.cbor" and "rec.crypt.cbor.payload".
const OffloadedPayloadSuffix = ".payload"

// UUID is a UUID value, a metadata type written as {"$uuid": ...} in Extended JSON and with tag 37 in WA-CBOR.
type UUID = common.UUID
