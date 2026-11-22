// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// AES-EAX encryption (Bellare, Rogaway, Wagner), streaming, with an empty header and a 16-byte tag, as pycryptodome:
// N = OMAC_0(nonce), H = OMAC_1(""), C = CTR_N(M) with a 128-bit counter, tag = N ^ H ^ OMAC_2(C).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
)

type aesEAXEncryption struct {
	ctr                 cipher.Stream
	nonceAndHeaderOMACs [AESBlockSize]byte
	ciphertextOMAC      aesCMAC
	finished            bool
}

func newAESEAXEncryption(key, nonce []byte) (*aesEAXEncryption, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, invalidArgument()
	}
	encryption := &aesEAXEncryption{}
	counterBlock := computeOMAC(block, 0, nonce)
	headerOMAC := computeOMAC(block, 1, nil)
	subtle.XORBytes(encryption.nonceAndHeaderOMACs[:], counterBlock[:], headerOMAC[:])
	encryption.ctr = cipher.NewCTR(block, counterBlock[:]) // The CTR stream keeps its partial block across calls
	clear(counterBlock[:])
	clear(headerOMAC[:])
	encryption.ciphertextOMAC.startOMACWithTweak(block, 2)
	return encryption, nil
}

func (encryption *aesEAXEncryption) update(input, output []byte) error {
	if encryption.finished {
		return wrongState()
	}
	encryption.ctr.XORKeyStream(output[:len(input)], input)
	encryption.ciphertextOMAC.update(output[:len(input)])
	return nil
}

func (encryption *aesEAXEncryption) finish() ([AEADTagSize]byte, error) {
	if encryption.finished {
		return [AEADTagSize]byte{}, wrongState()
	}
	encryption.finished = true
	tag := encryption.ciphertextOMAC.finish()
	subtle.XORBytes(tag[:], tag[:], encryption.nonceAndHeaderOMACs[:])
	clear(encryption.nonceAndHeaderOMACs[:])
	return tag, nil
}

func (encryption *aesEAXEncryption) wipe() {
	clear(encryption.nonceAndHeaderOMACs[:])
	encryption.ciphertextOMAC.wipe()
	encryption.finished = true
}
