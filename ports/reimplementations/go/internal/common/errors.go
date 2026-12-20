// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

// ErrorKind is the category of an error, named after the status codes of the C library so that the host tools of
// every implementation report the same status names. An ErrorKind is itself an error, so that
// errors.Is(err, ErrMissingPublicKey) tests the kind of any error of the library.
type ErrorKind int

// The error kinds, in the order of the C status codes (the zero value is not a kind).
const (
	// ErrInvalidArgument: an argument is invalid (sizes, options, a primitive used outside its contract).
	ErrInvalidArgument ErrorKind = iota + 1
	// ErrUnsupportedFormat: the device profile format string is missing or unknown.
	ErrUnsupportedFormat
	// ErrDecodingError: the bytes are not WA-CBOR.
	ErrDecodingError
	// ErrInvalidProfile: the device profile, its cryptoconf or the cryptainer metadata break a rule.
	ErrInvalidProfile
	// ErrUnsupportedType: a valid WA-CBOR item, or a Go value, outside the device profile sub-profile (float,
	// datetime, bignum, decimal, indefinite length, tag 55799, integer outside the signed 64-bit range).
	ErrUnsupportedType
	// ErrUnsupportedFeature: a feature that this build does not have, such as cryptainer creation in FIPS 140-only
	// mode.
	ErrUnsupportedFeature
	// ErrUnsupportedSignature: the cryptoconf asks for signatures, which this encryptor does not make.
	ErrUnsupportedSignature
	// ErrUnsupportedAlgorithm: an algorithm that this encryptor does not have.
	ErrUnsupportedAlgorithm
	// ErrMissingPublicKey: no trustee public key entry matches an asymmetric key cipher layer.
	ErrMissingPublicKey
	// ErrKeyConstraintViolation: a trustee public key breaks its sanity constraints.
	ErrKeyConstraintViolation
	// ErrNestingTooDeep: CBOR items or key cipher layers are nested beyond the configured limits.
	ErrNestingTooDeep
	// ErrOutOfMemory: an inline ciphertext would exceed the configured maximum size, or metadata would exceed
	// their maximum node count (the Go runtime aborts on allocation failure, so this kind is never returned
	// otherwise).
	ErrOutOfMemory
	// ErrRandomnessFailure: the random hook failed.
	ErrRandomnessFailure
	// ErrCryptoBackendFailure: a cryptographic function of the standard library or of a dependency failed.
	ErrCryptoBackendFailure
	// ErrSinkWriteFailure: an output writer failed.
	ErrSinkWriteFailure
	// ErrWrongState: a call made in the wrong encryptor state, or on a failed encryptor.
	ErrWrongState
	// ErrInternalError: a bug in the library: an internal consistency check failed.
	ErrInternalError
)

// AllErrorKinds lists every kind, in the order of the C status codes.
var AllErrorKinds = [...]ErrorKind{
	ErrInvalidArgument, ErrUnsupportedFormat, ErrDecodingError, ErrInvalidProfile, ErrUnsupportedType,
	ErrUnsupportedFeature, ErrUnsupportedSignature, ErrUnsupportedAlgorithm, ErrMissingPublicKey,
	ErrKeyConstraintViolation, ErrNestingTooDeep, ErrOutOfMemory, ErrRandomnessFailure, ErrCryptoBackendFailure,
	ErrSinkWriteFailure, ErrWrongState, ErrInternalError,
}

var errorKindNames = [...]struct{ status, description string }{
	ErrInvalidArgument:      {"WA_STATUS_INVALID_ARGUMENT", "invalid argument"},
	ErrUnsupportedFormat:    {"WA_STATUS_UNSUPPORTED_FORMAT", "unsupported or missing device profile format"},
	ErrDecodingError:        {"WA_STATUS_DECODING_ERROR", "invalid WA-CBOR data"},
	ErrInvalidProfile:       {"WA_STATUS_INVALID_PROFILE", "invalid device profile, cryptoconf or metadata"},
	ErrUnsupportedType:      {"WA_STATUS_UNSUPPORTED_TYPE", "unsupported WA-CBOR item (float, datetime, bignum, decimal, indefinite length, tag 55799 or integer outside int64)"},
	ErrUnsupportedFeature:   {"WA_STATUS_UNSUPPORTED_FEATURE", "unsupported feature (e.g. a document format not compiled in)"},
	ErrUnsupportedSignature: {"WA_STATUS_UNSUPPORTED_SIGNATURE", "signatures are not supported by this encryptor"},
	ErrUnsupportedAlgorithm: {"WA_STATUS_UNSUPPORTED_ALGORITHM", "unsupported algorithm"},
	ErrMissingPublicKey:     {"WA_STATUS_MISSING_PUBLIC_KEY", "no public key entry matches a key cipher layer"},
	ErrKeyConstraintViolation: {"WA_STATUS_KEY_CONSTRAINT_VIOLATION",
		"a public key violates its constraints"},
	ErrNestingTooDeep:       {"WA_STATUS_NESTING_TOO_DEEP", "nesting too deep"},
	ErrOutOfMemory:          {"WA_STATUS_OUT_OF_MEMORY", "out of memory"},
	ErrRandomnessFailure:    {"WA_STATUS_RANDOMNESS_FAILURE", "the random generator failed"},
	ErrCryptoBackendFailure: {"WA_STATUS_CRYPTO_BACKEND_FAILURE", "the crypto backend failed"},
	ErrSinkWriteFailure:     {"WA_STATUS_SINK_WRITE_FAILURE", "an output sink failed"},
	ErrWrongState:           {"WA_STATUS_WRONG_STATE", "call made in the wrong encryptor state"},
	ErrInternalError:        {"WA_STATUS_INTERNAL_ERROR", "internal error"},
}

func (kind ErrorKind) valid() bool {
	return kind >= ErrInvalidArgument && kind <= ErrInternalError
}

// StatusName is the name of the matching C status code, as printed by the host tools, such as
// "WA_STATUS_INVALID_PROFILE".
func (kind ErrorKind) StatusName() string {
	if !kind.valid() {
		return "WA_STATUS_INTERNAL_ERROR"
	}
	return errorKindNames[kind].status
}

// Error is the human-readable description of the kind, the same as the C library's.
func (kind ErrorKind) Error() string {
	if !kind.valid() {
		return "internal error"
	}
	return errorKindNames[kind].description
}

// Error is an error of the library: its kind, the location of the faulty item for device profile and metadata
// errors, and the error of the caller's writer or hook that caused it, if any.
type Error struct {
	// Kind is the category of the error.
	Kind ErrorKind
	// Location is the path of the faulty item, such as "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]",
	// or "" when there is none.
	Location string
	// Err is the error returned by a caller's writer or hook, or nil.
	Err error
}

// Error gives the text layout of every flightbox implementation, "WA_STATUS_<NAME>: <description> (at <location>):
// <detail>": the status name and the description of the kind, then the location and the wrapped error when present.
func (e *Error) Error() string {
	message := e.Kind.StatusName() + ": " + e.Kind.Error()
	if e.Location != "" {
		message += " (at " + e.Location + ")"
	}
	if e.Err != nil {
		message += ": " + e.Err.Error()
	}
	return message
}

// Is reports whether target is the kind of e, so that errors.Is(err, ErrMissingPublicKey) works.
func (e *Error) Is(target error) bool {
	kind, ok := target.(ErrorKind)
	return ok && kind == e.Kind
}

// Unwrap returns the error of the caller's writer or hook, or nil.
func (e *Error) Unwrap() error {
	return e.Err
}

// NewError returns an error of the given kind, without location.
func NewError(kind ErrorKind) *Error {
	return &Error{Kind: kind}
}

// NewErrorAt returns an error of the given kind at a location.
func NewErrorAt(kind ErrorKind, location string) *Error {
	return &Error{Kind: kind, Location: location}
}

// WrapError returns an error of the given kind wrapping a caller's error.
func WrapError(kind ErrorKind, cause error) *Error {
	return &Error{Kind: kind, Err: cause}
}

// KindOf returns the kind of an error of the library, or ErrInternalError for any other error.
func KindOf(err error) ErrorKind {
	switch typed := err.(type) {
	case *Error:
		return typed.Kind
	case ErrorKind:
		return typed
	}
	return ErrInternalError
}

// LocationOf returns the location of an error of the library, or "".
func LocationOf(err error) string {
	if typed, ok := err.(*Error); ok {
		return typed.Location
	}
	return ""
}
