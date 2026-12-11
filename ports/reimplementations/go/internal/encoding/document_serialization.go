// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

import (
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// OffloadedPayloadSuffix is appended to a cryptainer file name to name its offloaded payload file.
const OffloadedPayloadSuffix = ".payload"

// WriteDocument writes tree to sink in format, with the exact bytes of wacryptolib's default writer of that format.
// A failure of the sink gives the sink-write-failure error wrapping it.
func WriteDocument(tree *Value, format common.DocumentFormat, sink io.Writer) error {
	writer := &bufferedSinkWriter{sink: sink}
	if format == common.FormatCBOR {
		writeCBORNode(writer, tree)
	} else {
		writeJSONNode(writer, tree)
	}
	return writer.finish()
}

// SerializeToSecretBuffer returns S_F(tree) in a new secret buffer.
func SerializeToSecretBuffer(tree *Value, format common.DocumentFormat) *SecretBuffer {
	buffer := NewSecretBuffer(0)
	_ = WriteDocument(tree, format, buffer) // A secret buffer never fails
	return buffer
}

// SerializeToBytes returns S_F(tree), for values that are not secret (tests and the test driver).
func SerializeToBytes(tree *Value, format common.DocumentFormat) []byte {
	return SerializeToSecretBuffer(tree, format).Bytes()
}
