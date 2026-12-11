// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// EME-OAEP encoding (RFC 8017 section 7.1.1) with SHA-512 and MGF1-SHA-512 and an empty label, from a given seed.

import (
	"crypto/sha512"
	"encoding/binary"
)

// RSAOAEPSeedSize is the size of an OAEP seed.
const RSAOAEPSeedSize = SHA512DigestSize

// RSAOAEPSHA512Overhead is the room OAEP takes in a block: 2 * hLen + 2.
const RSAOAEPSHA512Overhead = 2*SHA512DigestSize + 2

func xorMGF1SHA512Mask(mgfSeed, target []byte) {
	digest := sha512.New()
	var counterBytes [4]byte
	var block [SHA512DigestSize]byte
	for counter, offset := uint32(0), 0; offset < len(target); counter, offset = counter+1, offset+SHA512DigestSize {
		digest.Reset()
		digest.Write(mgfSeed)
		binary.BigEndian.PutUint32(counterBytes[:], counter)
		digest.Write(counterBytes[:])
		digest.Sum(block[:0])
		end := min(offset+SHA512DigestSize, len(target))
		for index := offset; index < end; index++ {
			target[index] ^= block[index-offset]
		}
	}
	clear(block[:])
}

// RSAOAEPSHA512EncodePadding writes EM = 0x00 || maskedSeed || maskedDB of message into encodedMessage, whose length
// is that of the modulus.
func RSAOAEPSHA512EncodePadding(message []byte, seed *[RSAOAEPSeedSize]byte, encodedMessage []byte) error {
	modulusLength := len(encodedMessage)
	if modulusLength < RSAOAEPSHA512Overhead || len(message) > modulusLength-RSAOAEPSHA512Overhead {
		return invalidArgument()
	}
	encodedMessage[0] = 0x00
	maskedSeed := encodedMessage[1 : 1+SHA512DigestSize]
	maskedDB := encodedMessage[1+SHA512DigestSize:]
	// DB = lHash || PS || 0x01 || M, lHash being the digest of the empty label
	labelHash := sha512.Sum512(nil)
	paddingStringLength := len(maskedDB) - SHA512DigestSize - 1 - len(message)
	copy(maskedDB, labelHash[:])
	clear(maskedDB[SHA512DigestSize : SHA512DigestSize+paddingStringLength])
	maskedDB[SHA512DigestSize+paddingStringLength] = 0x01
	copy(maskedDB[SHA512DigestSize+paddingStringLength+1:], message)
	copy(maskedSeed, seed[:])
	// maskedDB = DB xor MGF1(seed); maskedSeed = seed xor MGF1(maskedDB)
	xorMGF1SHA512Mask(seed[:], maskedDB)
	xorMGF1SHA512Mask(maskedDB, maskedSeed)
	return nil
}
