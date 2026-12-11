// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// ML-KEM-768 encapsulation from 32 bytes of the random hook (design D9).
//
// Deviation, stated in the README: crypto/mlkem/mlkemtest.Encapsulate768 is documented "It must only be used for
// known-answer tests". It is ML-KEM.Encaps_internal with caller-given randomness m, which is what FIPS 203
// ML-KEM.Encaps does after drawing m from an approved generator: fed from a cryptographically secure hook, it is
// equivalent to mlkem.EncapsulationKey768.Encapsulate, which takes no randomness argument and would escape the hook.
// It is used in this one function only. In FIPS 140-only mode it refuses to run, which the encryptor checks up
// front (design D12).

import (
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// MLKEM768EncapsulateDerandomized returns the ciphertext and shared secret of the encapsulation to publicKey with the
// given 32 bytes of randomness. The modulus check of the key belongs to profile loading (CheckMLKEM768PublicKey): a
// key failing it that crypto/mlkem refuses gives the crypto-backend error, as the Rust backends do.
func MLKEM768EncapsulateDerandomized(publicKey, coins []byte) (ciphertext, sharedSecret []byte, err error) {
	if len(publicKey) != MLKEM768PublicKeySize || len(coins) != MLKEM768CoinsSize {
		return nil, nil, invalidArgument()
	}
	encapsulationKey, err := mlkem.NewEncapsulationKey768(publicKey)
	if err != nil {
		return nil, nil, cryptoBackendFailure(err)
	}
	sharedSecret, ciphertext, err = mlkemtest.Encapsulate768(encapsulationKey, coins)
	if err != nil {
		return nil, nil, cryptoBackendFailure(err)
	}
	return ciphertext, sharedSecret, nil
}

// encapsulateMLKEM768 draws the 32 bytes of encapsulation randomness from the random hook, and returns the
// 1088-byte ciphertext (enc) and the shared secret, used as is by the HPKE key schedule (KEM 0x0041).
func encapsulateMLKEM768(hooks common.PlatformHooks, publicKey []byte) (enc, sharedSecret []byte, err error) {
	if len(publicKey) != MLKEM768PublicKeySize {
		return nil, nil, invalidArgument()
	}
	var coins [MLKEM768CoinsSize]byte
	defer clear(coins[:])
	if err := FillRandomBytes(hooks, coins[:]); err != nil {
		return nil, nil, err
	}
	return MLKEM768EncapsulateDerandomized(publicKey, coins[:])
}
