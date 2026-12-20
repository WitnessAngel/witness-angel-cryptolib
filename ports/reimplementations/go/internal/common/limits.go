// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

// WACBORMaximumNestingDepth is the largest CBOR nesting depth of WA-CBOR documents.
const WACBORMaximumNestingDepth = 64

// MaxSharedSecretShardCount is the largest number of shards of a shared secret (encryptor specification, section
// 3.7): a format limit, readers rejecting shard indices above it, hence not configurable. Cryptoconf validation
// enforces it.
const MaxSharedSecretShardCount = 30

// Default limits, those of the C library.
const (
	// DefaultMaxKeyCipherNestingDepth: a key_cipher_layers list of a payload layer is at depth 1, the list of a
	// symmetric layer or of a shard one level deeper than the layer holding it.
	DefaultMaxKeyCipherNestingDepth = 8
	// DefaultMaxCBORNestingDepth is the maximum of WA-CBOR.
	DefaultMaxCBORNestingDepth = WACBORMaximumNestingDepth
	// DefaultMaxRSAModulusBits is the size of the largest RSA modulus accepted by default.
	DefaultMaxRSAModulusBits = 4096
)

// EncryptorLimits are applied when device profiles and metadata are loaded: inputs beyond them are rejected with an
// error. The zero value has the default limits.
type EncryptorLimits struct {
	maxKeyCipherNestingDepth int
	maxCBORNestingDepth      int
	maxRSAModulusBits        int
}

// DefaultEncryptorLimits returns the limits of the C library: a key cipher nesting depth of 8, a CBOR nesting depth
// of 64 and RSA moduli of at most 4096 bits.
func DefaultEncryptorLimits() EncryptorLimits {
	return EncryptorLimits{DefaultMaxKeyCipherNestingDepth, DefaultMaxCBORNestingDepth, DefaultMaxRSAModulusBits}
}

// NewEncryptorLimits returns limits with the given values, or the invalid-argument error unless the key cipher
// nesting depth is in 1..64, the CBOR nesting depth in 8..64 (WA-CBOR documents never nest deeper than 64), and the
// RSA modulus size a multiple of 8 in 2048..8192.
func NewEncryptorLimits(maxKeyCipherNestingDepth, maxCBORNestingDepth, maxRSAModulusBits int) (EncryptorLimits,
	error) {
	if maxKeyCipherNestingDepth < 1 || maxKeyCipherNestingDepth > 64 ||
		maxCBORNestingDepth < 8 || maxCBORNestingDepth > WACBORMaximumNestingDepth ||
		maxRSAModulusBits < 2048 || maxRSAModulusBits > 8192 || maxRSAModulusBits%8 != 0 {
		return EncryptorLimits{}, NewError(ErrInvalidArgument)
	}
	return EncryptorLimits{maxKeyCipherNestingDepth, maxCBORNestingDepth, maxRSAModulusBits}, nil
}

// MaxKeyCipherNestingDepth is the largest key cipher nesting depth accepted.
func (limits EncryptorLimits) MaxKeyCipherNestingDepth() int {
	if limits.maxKeyCipherNestingDepth == 0 {
		return DefaultMaxKeyCipherNestingDepth
	}
	return limits.maxKeyCipherNestingDepth
}

// MaxCBORNestingDepth is the largest CBOR item nesting depth accepted, for profiles and metadata.
func (limits EncryptorLimits) MaxCBORNestingDepth() int {
	if limits.maxCBORNestingDepth == 0 {
		return DefaultMaxCBORNestingDepth
	}
	return limits.maxCBORNestingDepth
}

// MaxRSAModulusBits is the size of the largest RSA modulus accepted, in bits.
func (limits EncryptorLimits) MaxRSAModulusBits() int {
	if limits.maxRSAModulusBits == 0 {
		return DefaultMaxRSAModulusBits
	}
	return limits.maxRSAModulusBits
}
