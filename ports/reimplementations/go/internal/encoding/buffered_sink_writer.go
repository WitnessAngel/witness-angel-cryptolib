// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

import (
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

const bufferedSinkWriterSize = 256

// bufferedSinkWriter gathers the small writes of the document writers into writes of up to 256 bytes to a sink,
// keeps the first failure (later writes are then dropped), and clears its buffer at the end, since serializations
// of secrets go through it.
type bufferedSinkWriter struct {
	sink    io.Writer
	buffer  [bufferedSinkWriterSize]byte
	length  int
	failure error
}

func (writer *bufferedSinkWriter) flush() {
	if writer.failure == nil && writer.length > 0 {
		if _, err := writer.sink.Write(writer.buffer[:writer.length]); err != nil {
			writer.failure = err
		}
	}
	writer.length = 0
}

func (writer *bufferedSinkWriter) write(p []byte) {
	if writer.failure != nil {
		return
	}
	if len(p) >= bufferedSinkWriterSize {
		// Large strings (an inline ciphertext in WA-CBOR) go straight to the sink
		writer.flush()
		if writer.failure == nil {
			if _, err := writer.sink.Write(p); err != nil {
				writer.failure = err
			}
		}
		return
	}
	for len(p) > 0 {
		if writer.length == bufferedSinkWriterSize {
			writer.flush()
			if writer.failure != nil {
				return
			}
		}
		count := copy(writer.buffer[writer.length:], p)
		writer.length += count
		p = p[count:]
	}
}

func (writer *bufferedSinkWriter) writeString(text string) {
	if writer.failure != nil {
		return
	}
	if len(text) >= bufferedSinkWriterSize {
		writer.flush()
		if writer.failure == nil {
			if _, err := io.WriteString(writer.sink, text); err != nil {
				writer.failure = err
			}
		}
		return
	}
	for len(text) > 0 {
		if writer.length == bufferedSinkWriterSize {
			writer.flush()
			if writer.failure != nil {
				return
			}
		}
		count := copy(writer.buffer[writer.length:], text)
		writer.length += count
		text = text[count:]
	}
}

func (writer *bufferedSinkWriter) writeByte(b byte) {
	if writer.failure != nil {
		return
	}
	if writer.length == bufferedSinkWriterSize {
		writer.flush()
		if writer.failure != nil {
			return
		}
	}
	writer.buffer[writer.length] = b
	writer.length++
}

// finish flushes what remains, clears the buffer, and returns the sink-write-failure error wrapping the first
// failure, if any.
func (writer *bufferedSinkWriter) finish() error {
	writer.flush()
	clear(writer.buffer[:])
	if writer.failure != nil {
		return common.WrapError(common.ErrSinkWriteFailure, writer.failure)
	}
	return nil
}
