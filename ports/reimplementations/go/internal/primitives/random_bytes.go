// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

import (
	"errors"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// Sizes of the primitives.
const (
	AESBlockSize              = 16
	AES256KeySize             = 32
	AEADTagSize               = 16
	ChaCha20Poly1305KeySize   = 32
	ChaCha20Poly1305NonceSize = 12
	X25519KeySize             = 32
	MLKEM768PublicKeySize     = 1184
	MLKEM768CiphertextSize    = 1088
	MLKEM768SharedSecretSize  = 32
	MLKEM768CoinsSize         = 32
	SHA256DigestSize          = 32
	SHA512DigestSize          = 64
)

// MinimumCheckedRandomDrawLength is the length from which a draw that comes back all zero is refused.
const MinimumCheckedRandomDrawLength = 16

// errAllZeroRandomDraw is the cause of the refusal of an all-zero draw.
var errAllZeroRandomDraw = errors.New("the random hook returned only zero bytes")

// FillRandomBytes fills buffer from the random hook; an empty buffer makes no call. On failure, the buffer is
// cleared (no partial output of a failed source is kept) and the error is the randomness error wrapping the hook's.
// The randomness error also refuses a draw of MinimumCheckedRandomDrawLength bytes or more that comes back all
// zero: callers pass zeroed buffers, so a hook reporting a success without writing gives such a draw, which a
// working generator gives with a probability of 2^-128 at most.
func FillRandomBytes(hooks common.PlatformHooks, buffer []byte) error {
	if len(buffer) == 0 {
		return nil
	}
	if err := hooks.FillRandom(buffer); err != nil {
		clear(buffer)
		return common.WrapError(common.ErrRandomnessFailure, err)
	}
	if len(buffer) >= MinimumCheckedRandomDrawLength {
		var accumulatedBits byte
		for _, b := range buffer {
			accumulatedBits |= b
		}
		if accumulatedBits == 0 {
			return common.WrapError(common.ErrRandomnessFailure, errAllZeroRandomDraw)
		}
	}
	return nil
}

// wipe clears every given slice.
func wipe(slices ...[]byte) {
	for _, slice := range slices {
		clear(slice)
	}
}
