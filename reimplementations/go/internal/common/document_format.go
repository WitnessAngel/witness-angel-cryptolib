// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

// DocumentFormat is the document format of a cryptainer, which also governs every structure serialized then
// encrypted inside it (spec section 2, S_F).
type DocumentFormat int

const (
	// FormatExtendedJSON is relaxed Extended JSON (spec section 2.1), the default.
	FormatExtendedJSON DocumentFormat = iota
	// FormatCBOR is WA-CBOR (docs/specifications/wa_cbor_document_format.md).
	FormatCBOR
)

// CryptainerSuffix is the lowercase suffix of cryptainer files of the format: ".crypt.json" or ".crypt.cbor".
func (format DocumentFormat) CryptainerSuffix() string {
	if format == FormatCBOR {
		return ".crypt.cbor"
	}
	return ".crypt.json"
}

// String is "json" or "cbor", the names of the host tools' --format option.
func (format DocumentFormat) String() string {
	if format == FormatCBOR {
		return "cbor"
	}
	return "json"
}

// Valid reports whether the format is one of the two formats.
func (format DocumentFormat) Valid() bool {
	return format == FormatExtendedJSON || format == FormatCBOR
}

// UUIDSize is the size of a UUID in bytes.
const UUIDSize = 16

// UUID is a UUID value, written as {"$uuid": ...} in Extended JSON and with tag 37 in WA-CBOR.
type UUID [UUIDSize]byte
