// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// Asymmetric key wrapping (spec section 6.5): the key struct {"cryptainer_metadata": ..., "key_bytes": ...} is
// serialized in the cryptainer's format, then encrypted with RSA_OAEP, ECIES_X25519 or ML_KEM_768.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// AsymmetricCipherAlgo is an asymmetric key cipher.
type AsymmetricCipherAlgo int

// The asymmetric ciphers.
const (
	RSAOAEP AsymmetricCipherAlgo = iota + 1
	ECIESX25519
	MLKEM768Cipher
)

// AsymmetricCipherAlgoFromName returns the cipher of a cryptoconf name, and false for any other name.
func AsymmetricCipherAlgoFromName(name string) (AsymmetricCipherAlgo, bool) {
	switch name {
	case "RSA_OAEP":
		return RSAOAEP, true
	case "ECIES_X25519":
		return ECIESX25519, true
	case "ML_KEM_768":
		return MLKEM768Cipher, true
	}
	return 0, false
}

// AsymmetricPublicKey is a trustee public key: an RSA key, or the bytes of an X25519 or ML-KEM-768 key.
type AsymmetricPublicKey struct {
	Algo     AsymmetricCipherAlgo
	RSA      *RSAPublicKey
	KeyBytes []byte
}

// AsymmetricEncryptToCipherdict encrypts plaintext with a public key, drawing its randomness from the random hook.
func AsymmetricEncryptToCipherdict(hooks common.PlatformHooks, publicKey *AsymmetricPublicKey,
	plaintext []byte) (*encoding.Value, error) {
	switch publicKey.Algo {
	case RSAOAEP:
		return RSAOAEPEncryptIntoChunks(hooks, publicKey.RSA, plaintext)
	case ECIESX25519:
		return HPKEBaseModeSealToCipherdict(hooks, DHKEMX25519, publicKey.KeyBytes, plaintext)
	case MLKEM768Cipher:
		return HPKEBaseModeSealToCipherdict(hooks, MLKEM768, publicKey.KeyBytes, plaintext)
	}
	return nil, invalidArgument()
}

// SerializeKeyStruct returns S_F of the key struct, with null metadata when cryptainerMetadata is nil.
func SerializeKeyStruct(format common.DocumentFormat, keyBytes []byte,
	cryptainerMetadata *encoding.Value) (*encoding.SecretBuffer, error) {
	metadata := encoding.NewNull()
	if cryptainerMetadata != nil {
		if cryptainerMetadata.Kind != encoding.KindMap {
			return nil, invalidArgument()
		}
		metadata = cryptainerMetadata
	}
	tree := encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "cryptainer_metadata", Value: metadata},
		encoding.MapEntry{Key: "key_bytes", Value: encoding.NewBytes(keyBytes)},
	))
	return encoding.SerializeToSecretBuffer(tree, format), nil
}

// AsymmetricWrapKeyStruct serializes the key struct of keyBytes and encrypts it with a public key.
func AsymmetricWrapKeyStruct(hooks common.PlatformHooks, publicKey *AsymmetricPublicKey,
	format common.DocumentFormat, keyBytes []byte, cryptainerMetadata *encoding.Value) (*encoding.Value, error) {
	serializedKeyStruct, err := SerializeKeyStruct(format, keyBytes, cryptainerMetadata)
	if err != nil {
		return nil, err
	}
	defer serializedKeyStruct.Wipe()
	return AsymmetricEncryptToCipherdict(hooks, publicKey, serializedKeyStruct.Bytes())
}
