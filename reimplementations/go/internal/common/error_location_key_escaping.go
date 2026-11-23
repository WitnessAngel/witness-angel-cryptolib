// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

// Map keys in error locations, written as the C library writes them: a location is printable ASCII without spaces.
// In a key, the bytes other than printable ASCII characters, and the space, '.', '[', ']' and backslash characters,
// are written as \xNN (two uppercase hexadecimal digits), so that a location holds no control character nor partial
// UTF-8 sequence, and cannot be mistaken for another path. The keys of the profile grammar are written as they are.

const uppercaseHexadecimalDigits = "0123456789ABCDEF"

// isPlainLocationKeyByte tells whether a byte of a map key is written as is in a location.
func isPlainLocationKeyByte(b byte) bool {
	return b > 0x20 && b < 0x7F && b != '.' && b != '[' && b != ']' && b != '\\'
}

// AppendEscapedLocationKey appends key to a location, escaped as said above.
func AppendEscapedLocationKey(location []byte, key string) []byte {
	for index := 0; index < len(key); index++ {
		b := key[index]
		if isPlainLocationKeyByte(b) {
			location = append(location, b)
		} else {
			location = append(location, '\\', 'x', uppercaseHexadecimalDigits[b>>4], uppercaseHexadecimalDigits[b&0x0F])
		}
	}
	return location
}
