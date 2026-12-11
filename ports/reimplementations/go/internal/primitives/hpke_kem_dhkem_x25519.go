// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// DHKEM(X25519, HKDF-SHA256) encapsulation (RFC 9180 section 4.1), the ephemeral scalar drawn from the random hook and
// given to crypto/ecdh.

import (
	"crypto/ecdh"
	"crypto/subtle"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// "KEM" || I2OSP(0x0020, 2)
var dhkemX25519SuiteID = []byte("KEM\x00\x20")

// X25519PublicKeyFromScalar returns the public key of a 32-byte scalar (clamped by the X25519 function).
func X25519PublicKeyFromScalar(scalar []byte) ([]byte, error) {
	privateKey, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, cryptoBackendFailure(err)
	}
	return privateKey.PublicKey().Bytes(), nil
}

// encapsulateDHKEMX25519 draws a 32-byte ephemeral scalar from the random hook, and returns its public key (enc) and
// the shared secret with the 32-byte publicKey. An all-zero Diffie-Hellman output (low-order public key) is the
// key-constraint error, whether crypto/ecdh or the check here sees it first.
func encapsulateDHKEMX25519(hooks common.PlatformHooks, publicKey []byte) (enc, sharedSecret []byte, err error) {
	if len(publicKey) != X25519KeySize {
		return nil, nil, invalidArgument()
	}
	var ephemeralScalar [X25519KeySize]byte
	defer clear(ephemeralScalar[:])
	if err := FillRandomBytes(hooks, ephemeralScalar[:]); err != nil {
		return nil, nil, err
	}
	ephemeralPrivateKey, err := ecdh.X25519().NewPrivateKey(ephemeralScalar[:])
	if err != nil {
		return nil, nil, cryptoBackendFailure(err)
	}
	enc = ephemeralPrivateKey.PublicKey().Bytes()
	remotePublicKey, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, invalidArgument()
	}
	dh, err := ephemeralPrivateKey.ECDH(remotePublicKey)
	if err != nil {
		return nil, nil, common.NewError(common.ErrKeyConstraintViolation)
	}
	defer clear(dh)
	if subtle.ConstantTimeCompare(dh, make([]byte, X25519KeySize)) == 1 {
		return nil, nil, common.NewError(common.ErrKeyConstraintViolation)
	}
	// kem_context = enc || pkRm
	kemContext := concatenate(enc, publicKey)
	eaePRK, err := hpkeLabeledExtract(dhkemX25519SuiteID, nil, "eae_prk", dh)
	if err != nil {
		return nil, nil, err
	}
	defer clear(eaePRK)
	sharedSecret, err = hpkeLabeledExpand(dhkemX25519SuiteID, eaePRK, "shared_secret", kemContext,
		hpkeSharedSecretSize)
	if err != nil {
		return nil, nil, err
	}
	return enc, sharedSecret, nil
}

// X25519SharedSecret returns X25519(scalar, u), for the conformance tests.
func X25519SharedSecret(scalar, u []byte) ([]byte, error) {
	privateKey, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, cryptoBackendFailure(err)
	}
	publicKey, err := ecdh.X25519().NewPublicKey(u)
	if err != nil {
		return nil, invalidArgument()
	}
	shared, err := privateKey.ECDH(publicKey)
	if err != nil {
		return nil, common.NewError(common.ErrKeyConstraintViolation)
	}
	return shared, nil
}
