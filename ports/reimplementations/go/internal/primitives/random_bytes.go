// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

import "github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"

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

// FillRandomBytes fills buffer from the random hook; an empty buffer makes no call. On failure, the buffer is
// cleared (no partial output of a failed source is kept) and the error is the randomness error wrapping the hook's.
func FillRandomBytes(hooks common.PlatformHooks, buffer []byte) error {
	if len(buffer) == 0 {
		return nil
	}
	if err := hooks.FillRandom(buffer); err != nil {
		clear(buffer)
		return common.WrapError(common.ErrRandomnessFailure, err)
	}
	return nil
}

// wipe clears every given slice.
func wipe(slices ...[]byte) {
	for _, slice := range slices {
		clear(slice)
	}
}
