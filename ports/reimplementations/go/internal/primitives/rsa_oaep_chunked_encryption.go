// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// RSA_OAEP key wrapping (spec section 3.5): the plaintext is cut into 60-byte chunks, each OAEP-SHA-512 encoded with
// a 64-byte seed drawn from the random hook, then raised to the public exponent modulo n, written on k bytes.
// The raw operation uses the constant-time filippo.io/bigmod (design D7), so it works with any public exponent the
// device profile accepts, up to n - 1.

import (
	"filippo.io/bigmod"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// RSAOAEPChunkSize is the plaintext size of each RSA-OAEP chunk.
const RSAOAEPChunkSize = 60

// RSAOAEPChunkCount is the number of chunks of a plaintext of plaintextLength bytes, computed without the
// plaintextLength + 59 that could exceed the int maximum.
func RSAOAEPChunkCount(plaintextLength int) int {
	count := plaintextLength / RSAOAEPChunkSize
	if plaintextLength%RSAOAEPChunkSize != 0 {
		count++
	}
	return count
}

// RSAPublicKey is an RSA public key with its precomputed modulus, immutable and safe for concurrent use.
type RSAPublicKey struct {
	Modulus        []byte
	PublicExponent []byte
	modulus        *bigmod.Modulus
}

// NewRSAPublicKey precomputes the modulus of a key: the invalid-argument error for a modulus that is even, has a
// leading zero byte or is too short for one OAEP chunk.
func NewRSAPublicKey(modulus, publicExponent []byte) (*RSAPublicKey, error) {
	if len(modulus) < RSAOAEPSHA512Overhead+RSAOAEPChunkSize || modulus[0] == 0 || modulus[len(modulus)-1]&1 == 0 ||
		len(publicExponent) == 0 {
		return nil, invalidArgument()
	}
	precomputed, err := bigmod.NewModulus(modulus)
	if err != nil {
		return nil, invalidArgument()
	}
	return &RSAPublicKey{Modulus: modulus, PublicExponent: publicExponent, modulus: precomputed}, nil
}

// RawPublicOperation returns input^e mod n on k bytes; input must be k bytes and below n.
func (key *RSAPublicKey) RawPublicOperation(input []byte) ([]byte, error) {
	if len(input) != len(key.Modulus) {
		return nil, invalidArgument()
	}
	base, err := bigmod.NewNat().SetBytes(input, key.modulus)
	if err != nil {
		return nil, invalidArgument()
	}
	output := bigmod.NewNat().Exp(base, key.PublicExponent, key.modulus).Bytes(key.modulus)
	// The base holds the encoded block: overwrite its limbs (the temporaries of Exp cannot be reached)
	_, _ = base.SetBytes(make([]byte, len(key.Modulus)), key.modulus)
	return output, nil
}

// RSAOAEPEncryptIntoChunks returns the cipherdict {"ciphertext_chunks": [...]} of plaintext, one 64-byte seed being
// drawn per chunk, in chunk order; an empty plaintext gives no chunk.
func RSAOAEPEncryptIntoChunks(hooks common.PlatformHooks, key *RSAPublicKey, plaintext []byte) (*encoding.Value,
	error) {
	encodedMessage := make([]byte, len(key.Modulus))
	defer clear(encodedMessage)
	var seed [RSAOAEPSeedSize]byte
	defer clear(seed[:])
	chunks := make([]*encoding.Value, 0, RSAOAEPChunkCount(len(plaintext)))
	// Offsets never exceed len(plaintext), so that they cannot wrap near the int maximum
	for offset := 0; offset < len(plaintext); {
		chunk := plaintext[offset : offset+min(RSAOAEPChunkSize, len(plaintext)-offset)]
		offset += len(chunk)
		if err := FillRandomBytes(hooks, seed[:]); err != nil {
			return nil, err
		}
		if err := RSAOAEPSHA512EncodePadding(chunk, &seed, encodedMessage); err != nil {
			return nil, err
		}
		clear(seed[:])
		ciphertext, err := key.RawPublicOperation(encodedMessage)
		if err != nil {
			return nil, err
		}
		chunks = append(chunks, encoding.NewBytes(ciphertext))
	}
	return encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "ciphertext_chunks", Value: encoding.NewArray(chunks...)},
	)), nil
}
