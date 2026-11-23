// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Standard base64 with padding (RFC 4648 section 4), as the "base64" field of Extended JSON $binary values. Secret
// bytes (serialized symkeys and key structs in Extended JSON) go through it, so symbols are computed without table
// lookups nor branches on the data (design D13); the output is that of a table-based encoder.

// lessThanMask returns 0xFFFFFFFF if x < y, else 0, for x and y below 2^31.
func lessThanMask(x, y uint32) uint32 {
	return uint32(int32(x-y) >> 31)
}

// base64Symbol maps the 6 low bits of sixBits to their symbol of the standard alphabet.
func base64Symbol(sixBits uint32) byte {
	x := sixBits & 0x3F
	isUpper := lessThanMask(x, 26)
	isLower := ^isUpper & lessThanMask(x, 52)
	isDigit := ^lessThanMask(x, 52) & lessThanMask(x, 62)
	isPlus := ^lessThanMask(x, 62) & lessThanMask(x, 63)
	isSlash := ^lessThanMask(x, 63)
	symbol := (isUpper & (x + 'A')) | (isLower & (x + 'a' - 26)) | (isDigit & (x + '0' - 52)) |
		(isPlus & '+') | (isSlash & '/')
	return byte(symbol)
}

func writeBase64(writer *bufferedSinkWriter, bytes []byte) {
	var group [4]byte
	index := 0
	for ; index+3 <= len(bytes); index += 3 {
		if writer.failure != nil {
			clear(group[:])
			return // The rest of a large content would be encoded for nothing
		}
		bits := uint32(bytes[index])<<16 | uint32(bytes[index+1])<<8 | uint32(bytes[index+2])
		group = [4]byte{base64Symbol(bits >> 18), base64Symbol(bits >> 12), base64Symbol(bits >> 6), base64Symbol(bits)}
		writer.write(group[:])
	}
	switch len(bytes) - index {
	case 1:
		bits := uint32(bytes[index]) << 16
		group = [4]byte{base64Symbol(bits >> 18), base64Symbol(bits >> 12), '=', '='}
		writer.write(group[:])
	case 2:
		bits := uint32(bytes[index])<<16 | uint32(bytes[index+1])<<8
		group = [4]byte{base64Symbol(bits >> 18), base64Symbol(bits >> 12), base64Symbol(bits >> 6), '='}
		writer.write(group[:])
	}
	clear(group[:])
}
