// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// Sanity constraints of trustee public keys (flightbox-device-profile capability), checked when a profile is loaded:
// every violation is the key-constraint error.

import (
	"math/big"
	"math/bits"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

const (
	minimumRSAModulusBits = 2048
	// Upper bound of RSA public exponents, e < 2^256 (FIPS 186-5, appendix A.1.1; device profile specification,
	// section 5): not configurable, so that every implementation accepts the same keys
	maximumRSAPublicExponentBits   = 256
	mlKEMModulus                   = 3329
	mlKEM768EncodedPolynomialsSize = 1152
)

func violation() error { return common.NewError(common.ErrKeyConstraintViolation) }

// CheckRSAPublicKey checks an RSA public key: no leading zero bytes, a modulus of 2048 bits to maximumModulusBits,
// odd modulus and exponent, 3 <= e < 2^256 (hence e < n), and gcd(n, e) = 1 (math/big on public values).
func CheckRSAPublicKey(modulus, publicExponent []byte, maximumModulusBits int) error {
	if len(modulus) == 0 || len(publicExponent) == 0 {
		return violation()
	}
	if modulus[0] == 0 || publicExponent[0] == 0 {
		return violation() // Leading zero bytes
	}
	if len(modulus) > maximumModulusBits/8 {
		return violation()
	}
	modulusBits := (len(modulus)-1)*8 + bits.Len8(modulus[0])
	if modulusBits < minimumRSAModulusBits || modulusBits > maximumModulusBits {
		return violation()
	}
	if modulus[len(modulus)-1]&1 == 0 || publicExponent[len(publicExponent)-1]&1 == 0 {
		return violation() // Even modulus or exponent
	}
	if len(publicExponent) == 1 && publicExponent[0] < 3 {
		return violation()
	}
	if len(publicExponent) > maximumRSAPublicExponentBits/8 {
		return violation() // e >= 2^256, without leading zero bytes
	}
	// e < n: without leading zeros, a shorter string is a smaller number
	if len(publicExponent) > len(modulus) ||
		(len(publicExponent) == len(modulus) && string(publicExponent) >= string(modulus)) {
		return violation()
	}
	n := new(big.Int).SetBytes(modulus)
	e := new(big.Int).SetBytes(publicExponent)
	if new(big.Int).GCD(nil, nil, n, e).Cmp(big.NewInt(1)) != 0 {
		return violation()
	}
	return nil
}

// Little-endian u-coordinates of RFC 7748 (section 5 and the Curve25519 low-order points).
var x25519LowOrderPoints = [5][X25519KeySize]byte{
	{},
	{1},
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a, 0xda, 0x09,
		0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b, 0x04, 0x44,
		0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	// p - 1
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
}

// CheckX25519PublicKey checks an X25519 public key: 32 bytes, top bit clear, canonical (below p = 2^255 - 19), and
// not a low-order point.
func CheckX25519PublicKey(publicKey []byte) error {
	if len(publicKey) != X25519KeySize {
		return violation()
	}
	if publicKey[X25519KeySize-1]&0x80 != 0 {
		return violation()
	}
	// u >= p: top byte 0x7f, the 30 middle bytes 0xff, the low byte >= 0xed
	if publicKey[X25519KeySize-1] == 0x7f && publicKey[0] >= 0xed {
		allMiddleBytesSet := true
		for _, b := range publicKey[1 : X25519KeySize-1] {
			if b != 0xff {
				allMiddleBytesSet = false
				break
			}
		}
		if allMiddleBytesSet {
			return violation()
		}
	}
	for _, point := range x25519LowOrderPoints {
		if [X25519KeySize]byte(publicKey) == point {
			return violation()
		}
	}
	return nil
}

// CheckMLKEM768PublicKey checks an ML-KEM-768 encapsulation key: 1184 bytes whose 1152 first bytes decode
// (ByteDecode_12) to coefficients below q = 3329 (the FIPS 203 modulus check).
func CheckMLKEM768PublicKey(publicKey []byte) error {
	if len(publicKey) != MLKEM768PublicKeySize {
		return violation()
	}
	for offset := 0; offset < mlKEM768EncodedPolynomialsSize; offset += 3 {
		first := uint16(publicKey[offset]) | uint16(publicKey[offset+1]&0x0f)<<8
		second := uint16(publicKey[offset+1])>>4 | uint16(publicKey[offset+2])<<4
		if first >= mlKEMModulus || second >= mlKEMModulus {
			return violation()
		}
	}
	return nil
}
