// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Relaxed Extended JSON writer, byte-identical to wacryptolib's dump_to_json_bytes() (spec section 2.1): ", " and
// ": " separators, keys in code point order (the bytewise order maps are kept in), ASCII output with lowercase
// \uXXXX escapes (surrogate pairs beyond the BMP) except for the short escapes of '"', '\\', '\b', '\f', '\n', '\r'
// and '\t', and "/" unescaped; bytes as {"$binary": {"base64": ..., "subType": "00"}}, UUIDs as {"$uuid": ...}.

import (
	"strconv"
	"unicode/utf8"
)

const hexadecimalDigits = "0123456789abcdef"

func writeUnicodeEscape(writer *bufferedSinkWriter, codeUnit rune) {
	escape := [6]byte{'\\', 'u', hexadecimalDigits[(codeUnit>>12)&0xF], hexadecimalDigits[(codeUnit>>8)&0xF],
		hexadecimalDigits[(codeUnit>>4)&0xF], hexadecimalDigits[codeUnit&0xF]}
	writer.write(escape[:])
}

func writeJSONString(writer *bufferedSinkWriter, text string) {
	writer.writeByte('"')
	for _, character := range text {
		switch {
		case character == '"':
			writer.writeString(`\"`)
		case character == '\\':
			writer.writeString(`\\`)
		case character == '\b':
			writer.writeString(`\b`)
		case character == '\f':
			writer.writeString(`\f`)
		case character == '\n':
			writer.writeString(`\n`)
		case character == '\r':
			writer.writeString(`\r`)
		case character == '\t':
			writer.writeString(`\t`)
		case character >= ' ' && character <= '~':
			writer.writeByte(byte(character))
		case character > 0xFFFF:
			// Surrogate pair beyond the BMP
			offset := character - 0x10000
			writeUnicodeEscape(writer, 0xD800+(offset>>10))
			writeUnicodeEscape(writer, 0xDC00+(offset&0x3FF))
		default:
			writeUnicodeEscape(writer, character)
		}
	}
	writer.writeByte('"')
}

func writeJSONInteger(writer *bufferedSinkWriter, integer int64) {
	var digits [20]byte
	writer.write(strconv.AppendInt(digits[:0], integer, 10))
}

func writeJSONBytes(writer *bufferedSinkWriter, bytes []byte) {
	writer.writeString(`{"$binary": {"base64": "`)
	writeBase64(writer, bytes)
	writer.writeString(`", "subType": "00"}}`)
}

func writeJSONNode(writer *bufferedSinkWriter, node *Value) {
	if writer.failure != nil {
		return // The sink has failed: the rest of the tree is not encoded
	}
	switch node.Kind {
	case KindNull:
		writer.writeString("null")
	case KindBool:
		if node.Bool {
			writer.writeString("true")
		} else {
			writer.writeString("false")
		}
	case KindInteger:
		writeJSONInteger(writer, node.Integer)
	case KindText:
		writeJSONString(writer, node.Text)
	case KindBytes:
		writeJSONBytes(writer, node.Bytes)
	case KindUUID:
		writer.writeString(`{"$uuid": "`)
		for _, b := range node.UUID {
			writer.writeByte(hexadecimalDigits[b>>4])
			writer.writeByte(hexadecimalDigits[b&0xF])
		}
		writer.writeString(`"}`)
	case KindArray:
		writer.writeByte('[')
		for index, item := range node.Items {
			if index != 0 {
				writer.writeString(", ")
			}
			writeJSONNode(writer, item)
		}
		writer.writeByte(']')
	case KindMap:
		// Entries are kept sorted bytewise, which is the code point order of sort_keys
		writer.writeByte('{')
		for index, entry := range node.Map.Entries() {
			if index != 0 {
				writer.writeString(", ")
			}
			writeJSONString(writer, entry.Key)
			writer.writeString(": ")
			writeJSONNode(writer, entry.Value)
		}
		writer.writeByte('}')
	}
}

// validUTF8 tells whether text is valid UTF-8 (the writers require it of every text node and key).
func validUTF8(text string) bool {
	return utf8.ValidString(text)
}
