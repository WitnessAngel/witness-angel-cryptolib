// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// AES-CMAC (NIST SP 800-38B, RFC 4493), streaming, and the OMAC_t of EAX: OMAC_t(M) = CMAC([0]*15 || t || M).

import (
	"crypto/cipher"
	"crypto/subtle"
)

func doubleSubkey(input *[AESBlockSize]byte) [AESBlockSize]byte {
	carryMask := 0 - (input[0] >> 7)
	var output [AESBlockSize]byte
	for index := 0; index < AESBlockSize-1; index++ {
		output[index] = input[index]<<1 | input[index+1]>>7
	}
	output[AESBlockSize-1] = input[AESBlockSize-1]<<1 ^ (0x87 & carryMask)
	return output
}

// aesCMAC is a streaming CMAC over an AES block cipher; the last block is kept pending until finish.
type aesCMAC struct {
	block         cipher.Block
	chainingValue [AESBlockSize]byte
	subkey1       [AESBlockSize]byte
	subkey2       [AESBlockSize]byte
	pendingBlock  [AESBlockSize]byte
	pendingLength int
}

func (cmac *aesCMAC) start(block cipher.Block) {
	var encryptedZeroBlock [AESBlockSize]byte
	block.Encrypt(encryptedZeroBlock[:], encryptedZeroBlock[:])
	*cmac = aesCMAC{block: block}
	cmac.subkey1 = doubleSubkey(&encryptedZeroBlock)
	cmac.subkey2 = doubleSubkey(&cmac.subkey1)
	clear(encryptedZeroBlock[:])
}

func (cmac *aesCMAC) startOMACWithTweak(block cipher.Block, tweak byte) {
	cmac.start(block)
	var tweakBlock [AESBlockSize]byte
	tweakBlock[AESBlockSize-1] = tweak
	cmac.update(tweakBlock[:])
}

func (cmac *aesCMAC) processBlock(input []byte) {
	subtle.XORBytes(cmac.chainingValue[:], cmac.chainingValue[:], input[:AESBlockSize])
	cmac.block.Encrypt(cmac.chainingValue[:], cmac.chainingValue[:])
}

func (cmac *aesCMAC) update(data []byte) {
	if len(data) == 0 {
		return
	}
	fillLength := copy(cmac.pendingBlock[cmac.pendingLength:], data)
	cmac.pendingLength += fillLength
	data = data[fillLength:]
	if len(data) == 0 {
		return // The pending block may be the last one
	}
	cmac.processBlock(cmac.pendingBlock[:])
	bulkLength := ((len(data) - 1) / AESBlockSize) * AESBlockSize
	for offset := 0; offset < bulkLength; offset += AESBlockSize {
		cmac.processBlock(data[offset:])
	}
	rest := data[bulkLength:]
	cmac.pendingLength = copy(cmac.pendingBlock[:], rest)
}

func (cmac *aesCMAC) finish() [AESBlockSize]byte {
	subkey := &cmac.subkey2
	if cmac.pendingLength == AESBlockSize {
		subkey = &cmac.subkey1 // Complete final block
	} else {
		cmac.pendingBlock[cmac.pendingLength] = 0x80
		clear(cmac.pendingBlock[cmac.pendingLength+1:])
	}
	subtle.XORBytes(cmac.pendingBlock[:], cmac.pendingBlock[:], subkey[:])
	cmac.processBlock(cmac.pendingBlock[:])
	tag := cmac.chainingValue
	cmac.wipe()
	return tag
}

func (cmac *aesCMAC) wipe() {
	clear(cmac.chainingValue[:])
	clear(cmac.subkey1[:])
	clear(cmac.subkey2[:])
	clear(cmac.pendingBlock[:])
	cmac.pendingLength = 0
}

// computeOMAC returns OMAC_tweak(data).
func computeOMAC(block cipher.Block, tweak byte, data []byte) [AESBlockSize]byte {
	var cmac aesCMAC
	cmac.startOMACWithTweak(block, tweak)
	cmac.update(data)
	return cmac.finish()
}

// ComputeAESCMAC returns AES-CMAC(key, message), for the test vectors.
func ComputeAESCMAC(block cipher.Block, message []byte) [AESBlockSize]byte {
	var cmac aesCMAC
	cmac.start(block)
	cmac.update(message)
	return cmac.finish()
}

// AESCMACSubkeys returns the subkeys K1 and K2 of a key, for the test vectors.
func AESCMACSubkeys(block cipher.Block) ([AESBlockSize]byte, [AESBlockSize]byte) {
	var cmac aesCMAC
	cmac.start(block)
	return cmac.subkey1, cmac.subkey2
}
