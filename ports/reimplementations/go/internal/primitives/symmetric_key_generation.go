// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// Symkeys (spec section 3.3): a 32-byte key, then a 16-byte IV (AES_CBC) or nonce (AES_EAX) or a 12-byte nonce
// (CHACHA20_POLY1305), drawn in that order; serialized as {"key": ..., "iv" or "nonce": ...}.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// SymkeyKeySize is the size of every symmetric key.
const SymkeyKeySize = 32

const symkeyMaximumIVOrNonceSize = 16

// SymmetricCipherAlgo is a payload or symmetric key cipher.
type SymmetricCipherAlgo int

// The symmetric ciphers.
const (
	AESCBC SymmetricCipherAlgo = iota + 1
	AESEAX
	ChaCha20Poly1305
)

// SymmetricCipherAlgoFromName returns the cipher of a cryptoconf name, and false for any other name.
func SymmetricCipherAlgoFromName(name string) (SymmetricCipherAlgo, bool) {
	switch name {
	case "AES_CBC":
		return AESCBC, true
	case "AES_EAX":
		return AESEAX, true
	case "CHACHA20_POLY1305":
		return ChaCha20Poly1305, true
	}
	return 0, false
}

// Valid tells whether the value is one of the symmetric ciphers.
func (algo SymmetricCipherAlgo) Valid() bool {
	return algo >= AESCBC && algo <= ChaCha20Poly1305
}

// IVOrNonceFieldName is the name of the symkey field holding the IV or nonce.
func (algo SymmetricCipherAlgo) IVOrNonceFieldName() string {
	if algo == AESCBC {
		return "iv"
	}
	return "nonce"
}

// IVOrNonceLength is the length of the IV or nonce.
func (algo SymmetricCipherAlgo) IVOrNonceLength() int {
	if algo == ChaCha20Poly1305 {
		return ChaCha20Poly1305NonceSize
	}
	return 16
}

// HasTag tells whether the cipher is an AEAD with a 16-byte tag.
func (algo SymmetricCipherAlgo) HasTag() bool {
	return algo != AESCBC
}

// Symkey is a symmetric key and its IV or nonce; Wipe clears it.
type Symkey struct {
	CipherAlgo SymmetricCipherAlgo
	Key        [SymkeyKeySize]byte
	ivOrNonce  [symkeyMaximumIVOrNonceSize]byte
}

// GenerateSymkey draws a symkey from the random hook: the key, then the IV or nonce.
func GenerateSymkey(hooks common.PlatformHooks, algo SymmetricCipherAlgo) (*Symkey, error) {
	if !algo.Valid() {
		return nil, invalidArgument()
	}
	symkey := &Symkey{CipherAlgo: algo}
	if err := FillRandomBytes(hooks, symkey.Key[:]); err != nil {
		return nil, err
	}
	if err := FillRandomBytes(hooks, symkey.ivOrNonce[:algo.IVOrNonceLength()]); err != nil {
		symkey.Wipe()
		return nil, err
	}
	return symkey, nil
}

// SymkeyFromParts returns a symkey of given bytes (test vectors), or false unless key is 32 bytes and ivOrNonce has
// the length of the algorithm.
func SymkeyFromParts(algo SymmetricCipherAlgo, key, ivOrNonce []byte) (*Symkey, bool) {
	if !algo.Valid() || len(key) != SymkeyKeySize || len(ivOrNonce) != algo.IVOrNonceLength() {
		return nil, false
	}
	symkey := &Symkey{CipherAlgo: algo}
	copy(symkey.Key[:], key)
	copy(symkey.ivOrNonce[:], ivOrNonce)
	return symkey, true
}

// IVOrNonce returns the IV or nonce.
func (symkey *Symkey) IVOrNonce() []byte {
	return symkey.ivOrNonce[:symkey.CipherAlgo.IVOrNonceLength()]
}

// Serialize returns S_F of {"key": ..., "iv" or "nonce": ...} in a secret buffer.
func (symkey *Symkey) Serialize(format common.DocumentFormat) *encoding.SecretBuffer {
	tree := encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "key", Value: encoding.NewBytes(symkey.Key[:])},
		encoding.MapEntry{Key: symkey.CipherAlgo.IVOrNonceFieldName(), Value: encoding.NewBytes(symkey.IVOrNonce())},
	))
	return encoding.SerializeToSecretBuffer(tree, format)
}

// Wipe clears the key and the IV or nonce.
func (symkey *Symkey) Wipe() {
	if symkey == nil {
		return
	}
	clear(symkey.Key[:])
	clear(symkey.ivOrNonce[:])
}
