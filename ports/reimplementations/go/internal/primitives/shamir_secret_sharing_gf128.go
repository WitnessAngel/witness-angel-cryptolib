// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// Shamir secret sharing over GF(2^128) (spec section 3.7), as pycryptodome's Shamir applied to each 16-byte chunk of
// the PKCS#7-padded secret: per chunk, threshold - 1 random coefficients are drawn, highest degree first, the chunk
// being the constant term, and shard i (1-based) gets the polynomial's value at i.

import (
	"encoding/binary"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// GF128ElementSize is the size of an element of GF(2^128).
const GF128ElementSize = 16

// GF128Multiply multiplies two elements of GF(2^128), big-endian polynomials over the modulus x^128 + x^7 + x^2 +
// x + 1 (pycryptodome's convention), without branches on the values.
func GF128Multiply(a, b *[GF128ElementSize]byte) [GF128ElementSize]byte {
	aHigh, aLow := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])
	bHigh, bLow := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	var resultHigh, resultLow uint64
	// Horner over the bits of b, from x^127 down to x^0: result = result * x + bit * a
	for bitIndex := 127; bitIndex >= 0; bitIndex-- {
		overflowMask := 0 - (resultHigh >> 63)
		resultHigh = resultHigh<<1 | resultLow>>63
		resultLow = resultLow<<1 ^ (0x87 & overflowMask)
		var bit uint64
		if bitIndex >= 64 {
			bit = (bHigh >> (bitIndex - 64)) & 1
		} else {
			bit = (bLow >> bitIndex) & 1
		}
		bitMask := 0 - bit
		resultHigh ^= aHigh & bitMask
		resultLow ^= aLow & bitMask
	}
	var result [GF128ElementSize]byte
	binary.BigEndian.PutUint64(result[:8], resultHigh)
	binary.BigEndian.PutUint64(result[8:], resultLow)
	return result
}

// ShamirShards are the shards of a secret, in one buffer; Wipe clears it.
type ShamirShards struct {
	shards      []byte
	shardLength int
}

// Count returns the number of shards.
func (shards *ShamirShards) Count() int {
	return len(shards.shards) / shards.shardLength
}

// Shard returns shard index (0-based), owned by the shards.
func (shards *ShamirShards) Shard(index int) []byte {
	return shards.shards[index*shards.shardLength : (index+1)*shards.shardLength]
}

// Wipe clears the shards.
func (shards *ShamirShards) Wipe() {
	if shards != nil {
		clear(shards.shards)
	}
}

// ShamirSplitSecretIntoShards splits secret into shardCount shards, any thresholdCount of which recombine it; the
// invalid-argument error unless 1 <= thresholdCount <= shardCount <= common.MaxSharedSecretShardCount, and when the
// shards would not fit in an int-sized buffer (a 32-bit platform, a large secret).
func ShamirSplitSecretIntoShards(hooks common.PlatformHooks, secret []byte, shardCount,
	thresholdCount int) (*ShamirShards, error) {
	if thresholdCount < 1 || thresholdCount > shardCount || shardCount > common.MaxSharedSecretShardCount {
		return nil, invalidArgument()
	}
	paddedLength, fits := common.CheckedAdd(len(secret), PKCS7PaddingLength(uint64(len(secret))))
	if !fits {
		return nil, invalidArgument()
	}
	totalLength, fits := common.CheckedMul(shardCount, paddedLength)
	if !fits {
		return nil, invalidArgument()
	}
	// Shares accumulate in place, by Horner's rule: share_i = share_i * i + coefficient, with share_i = 0 at first
	shards := &ShamirShards{shards: make([]byte, totalLength), shardLength: paddedLength}
	var chunk, coefficient, indexElement [GF128ElementSize]byte
	defer wipe(chunk[:], coefficient[:])
	for chunkOffset := 0; chunkOffset < paddedLength; chunkOffset += GF128ElementSize {
		// The chunk, the last one completed by its PKCS#7 padding
		dataLength := copy(chunk[:], secret[min(chunkOffset, len(secret)):])
		if dataLength < GF128ElementSize {
			pkcs7PadFinalBlock(&chunk, dataLength)
		}
		// Random coefficients from the highest degree down, then the chunk itself as constant term
		for coefficientIndex := 0; coefficientIndex < thresholdCount; coefficientIndex++ {
			if coefficientIndex+1 < thresholdCount {
				if err := FillRandomBytes(hooks, coefficient[:]); err != nil {
					shards.Wipe()
					return nil, err
				}
			} else {
				coefficient = chunk
			}
			for shardIndex := 0; shardIndex < shardCount; shardIndex++ {
				binary.BigEndian.PutUint64(indexElement[8:], uint64(shardIndex)+1)
				share := (*[GF128ElementSize]byte)(shards.shards[shardIndex*paddedLength+chunkOffset:])
				product := GF128Multiply(share, &indexElement)
				for index := range share {
					share[index] = product[index] ^ coefficient[index]
				}
				clear(product[:])
			}
		}
	}
	return shards, nil
}
