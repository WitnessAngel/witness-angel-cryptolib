// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// HPKE base mode (RFC 9180), single-shot seal at sequence number 0, with HKDF-SHA256 (KDF 0x0001) and
// ChaCha20-Poly1305 (AEAD 0x0003), over the two KEMs of the asymmetric key ciphers (spec section 3.5):
// DHKEM(X25519, HKDF-SHA256) for ECIES_X25519 (KEM 0x0020) and ML-KEM-768 for ML_KEM_768 (KEM 0x0041). Written here,
// not taken from crypto/hpke, so that every random value comes from the platform hook (design D5, D6).

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

const (
	hpkeKDFIDHKDFSHA256           = 0x0001
	hpkeAEADIDChaCha20Poly1305    = 0x0003
	hpkeModeBase                  = 0x00
	hpkeVersionLabel              = "HPKE-v1"
	hpkeSharedSecretSize          = 32
	hkdfSHA256PRKSize             = SHA256DigestSize
	hkdfSHA256MaximumOutputLength = 255 * SHA256DigestSize
)

// HPKEKEM is one of the two KEMs of the HPKE-based key ciphers.
type HPKEKEM int

// The KEMs.
const (
	DHKEMX25519 HPKEKEM = iota + 1
	MLKEM768
)

// KEMID is the HPKE identifier of the KEM.
func (kem HPKEKEM) KEMID() uint16 {
	if kem == MLKEM768 {
		return 0x0041
	}
	return 0x0020
}

// PublicKeyLength is the length of the KEM's public keys.
func (kem HPKEKEM) PublicKeyLength() int {
	if kem == MLKEM768 {
		return MLKEM768PublicKeySize
	}
	return X25519KeySize
}

// EncLength is the length of the encapsulated key enc.
func (kem HPKEKEM) EncLength() int {
	if kem == MLKEM768 {
		return MLKEM768CiphertextSize
	}
	return X25519KeySize
}

func (kem HPKEKEM) encapsulate(hooks common.PlatformHooks, publicKey []byte) (enc, sharedSecret []byte, err error) {
	if kem == MLKEM768 {
		return encapsulateMLKEM768(hooks, publicKey)
	}
	return encapsulateDHKEMX25519(hooks, publicKey)
}

func concatenate(parts ...[]byte) []byte {
	length := 0
	for _, part := range parts {
		length += len(part)
	}
	joined := make([]byte, 0, length)
	for _, part := range parts {
		joined = append(joined, part...)
	}
	return joined
}

// HKDFSHA256Extract is HKDF-Extract; an empty salt stands for 32 zero bytes (HMAC pads keys with zeros).
func HKDFSHA256Extract(salt, ikm []byte) ([]byte, error) {
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, cryptoBackendFailure(err)
	}
	return prk, nil
}

// HKDFSHA256Expand is HKDF-Expand to 1 to 8160 bytes.
func HKDFSHA256Expand(prk, info []byte, length int) ([]byte, error) {
	if length < 1 || length > hkdfSHA256MaximumOutputLength {
		return nil, invalidArgument()
	}
	okm, err := hkdf.Expand(sha256.New, prk, string(info), length)
	if err != nil {
		return nil, cryptoBackendFailure(err)
	}
	return okm, nil
}

// hpkeLabeledExtract is LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm).
func hpkeLabeledExtract(suiteID, salt []byte, label string, ikm []byte) ([]byte, error) {
	labeledIKM := concatenate([]byte(hpkeVersionLabel), suiteID, []byte(label), ikm)
	defer clear(labeledIKM)
	return HKDFSHA256Extract(salt, labeledIKM)
}

// hpkeLabeledExpand is LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id ||
// label || info, L).
func hpkeLabeledExpand(suiteID, prk []byte, label string, info []byte, length int) ([]byte, error) {
	if length > 0xFFFF {
		return nil, invalidArgument()
	}
	var lengthBytes [2]byte
	binary.BigEndian.PutUint16(lengthBytes[:], uint16(length))
	labeledInfo := concatenate(lengthBytes[:], []byte(hpkeVersionLabel), suiteID, []byte(label), info)
	return HKDFSHA256Expand(prk, labeledInfo, length)
}

// hpkeBaseModeKeySchedule is KeySchedule for mode Base (empty psk and psk_id): the AEAD key and base nonce.
func hpkeBaseModeKeySchedule(kemID uint16, sharedSecret, info []byte) (key, baseNonce []byte, err error) {
	suiteID := []byte("HPKE\x00\x00\x00\x00\x00\x00")
	binary.BigEndian.PutUint16(suiteID[4:], kemID)
	binary.BigEndian.PutUint16(suiteID[6:], hpkeKDFIDHKDFSHA256)
	binary.BigEndian.PutUint16(suiteID[8:], hpkeAEADIDChaCha20Poly1305)
	// key_schedule_context = mode || psk_id_hash || info_hash
	pskIDHash, err := hpkeLabeledExtract(suiteID, nil, "psk_id_hash", nil)
	if err != nil {
		return nil, nil, err
	}
	infoHash, err := hpkeLabeledExtract(suiteID, nil, "info_hash", info)
	if err != nil {
		return nil, nil, err
	}
	keyScheduleContext := concatenate([]byte{hpkeModeBase}, pskIDHash, infoHash)
	// secret = LabeledExtract(shared_secret, "secret", psk = "")
	secret, err := hpkeLabeledExtract(suiteID, sharedSecret, "secret", nil)
	if err != nil {
		return nil, nil, err
	}
	defer clear(secret)
	if key, err = hpkeLabeledExpand(suiteID, secret, "key", keyScheduleContext, ChaCha20Poly1305KeySize); err != nil {
		return nil, nil, err
	}
	if baseNonce, err = hpkeLabeledExpand(suiteID, secret, "base_nonce", keyScheduleContext,
		ChaCha20Poly1305NonceSize); err != nil {
		clear(key)
		return nil, nil, err
	}
	return key, baseNonce, nil
}

// HPKEBaseModeSeal encapsulates to publicKey (of the KEM's public key length), drawing the KEM randomness from the
// random hook, then seals plaintext at sequence number 0: it returns enc and sealed = ciphertext || tag.
func HPKEBaseModeSeal(hooks common.PlatformHooks, kem HPKEKEM, publicKey, info, aad, plaintext []byte) (enc,
	sealed []byte, err error) {
	if len(publicKey) != kem.PublicKeyLength() {
		return nil, nil, invalidArgument()
	}
	enc, sharedSecret, err := kem.encapsulate(hooks, publicKey)
	if err != nil {
		return nil, nil, err
	}
	key, baseNonce, err := hpkeBaseModeKeySchedule(kem.KEMID(), sharedSecret, info)
	clear(sharedSecret)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(key, baseNonce)
	// Sequence number 0: the nonce is the base nonce
	sealed, err = ChaCha20Poly1305Seal(key, baseNonce, aad, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return enc, sealed, nil
}

// HPKEBaseModeSealToCipherdict returns the cipherdict {"kem_ciphertext": enc, "ciphertext": sealed}, with empty
// info and AAD.
func HPKEBaseModeSealToCipherdict(hooks common.PlatformHooks, kem HPKEKEM, publicKey,
	plaintext []byte) (*encoding.Value, error) {
	enc, sealed, err := HPKEBaseModeSeal(hooks, kem, publicKey, nil, nil, plaintext)
	if err != nil {
		return nil, err
	}
	return encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "kem_ciphertext", Value: encoding.NewBytes(enc)},
		encoding.MapEntry{Key: "ciphertext", Value: encoding.NewBytes(sealed)},
	)), nil
}
