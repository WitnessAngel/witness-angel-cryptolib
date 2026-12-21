// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Framing of flightbox files (docs/specifications/flightbox_file_format.md, sections 1 to 4 and 11.1): the label,
// the chunk headers in their shortest form, the check of the length announced by each header, the sizes of the
// documents, and the destination, which writes and commits.

import (
	"encoding/binary"
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// FlightboxFileLabel is the CBOR sequence label of RFC 9277 that starts every flightbox file: tag 55800, around the
// tag 0x57414353 ("WACS"), around the byte string "BOR" (section 2).
var FlightboxFileLabel = [12]byte{0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52}

// MaximumFlightboxDocumentSize is the largest encoded size of a head or a tail (section 3).
const MaximumFlightboxDocumentSize = 16 * 1024 * 1024

// FlightboxFileSuffix is the suffix of a flightbox file, appended to the basename of the recording.
const FlightboxFileSuffix = ".flightbox"

// TemporaryFileSuffix is appended to the name of a flightbox file while it is written (section 5.1).
const TemporaryFileSuffix = "~"

// taggedPayloadMACsExtraSize is the encoded size of {"tag": <16 bytes>} minus that of null: A1 63 74 61 67 50
// <16 bytes> replaces F6.
const taggedPayloadMACsExtraSize = 6 + primitives.AEADTagSize - 1

const cborMajorTypeBytes = 2 << 5

// FlightboxFileDestination is where a flightbox file encryptor writes the file: Sync commits the bytes written so
// far to the storage device. An *os.File is one.
type FlightboxFileDestination interface {
	io.Writer
	Sync() error
}

// flightboxFileWriter writes to the destination of the caller, turning short writes into failures, and every
// failure into the sink-write-failure error wrapping it.
type flightboxFileWriter struct {
	destination FlightboxFileDestination
}

// Write is the io.Writer given to the document writer, which wraps its errors itself.
func (writer *flightboxFileWriter) Write(p []byte) (int, error) {
	written, err := writer.destination.Write(p)
	if err == nil && written != len(p) {
		err = io.ErrShortWrite
	}
	return written, err
}

func (writer *flightboxFileWriter) write(p []byte) error {
	if _, err := writer.Write(p); err != nil {
		return common.WrapError(common.ErrSinkWriteFailure, err)
	}
	return nil
}

func (writer *flightboxFileWriter) sync() error {
	if err := writer.destination.Sync(); err != nil {
		return common.WrapError(common.ErrSinkWriteFailure, err)
	}
	return nil
}

// writeChunkHeader writes the header of a chunk of contentLength bytes, in its shortest form; nothing for an empty
// chunk, which writers never write (section 4).
func writeChunkHeader(writer *flightboxFileWriter, contentLength int) error {
	if contentLength == 0 {
		return nil
	}
	var header [9]byte
	argument := uint64(contentLength)
	headerLength := 1
	switch {
	case argument < 24:
		header[0] = cborMajorTypeBytes | byte(argument)
	case argument <= 0xFF:
		header[0], header[1], headerLength = cborMajorTypeBytes|24, byte(argument), 2
	case argument <= 0xFFFF:
		header[0], headerLength = cborMajorTypeBytes|25, 3
		binary.BigEndian.PutUint16(header[1:], uint16(argument))
	case argument <= 0xFFFFFFFF:
		header[0], headerLength = cborMajorTypeBytes|26, 5
		binary.BigEndian.PutUint32(header[1:], uint32(argument))
	default:
		header[0], headerLength = cborMajorTypeBytes|27, 9
		binary.BigEndian.PutUint64(header[1:], argument)
	}
	return writer.write(header[:headerLength])
}

// chunkContentOutput receives the content of one chunk, whose length was announced by its header: it refuses the
// bytes beyond that length, and checkComplete reports a content shorter or longer than announced as an internal
// failure (section 11.1).
type chunkContentOutput struct {
	writer          *flightboxFileWriter
	remainingLength int
	hasOverflowed   bool
}

func (output *chunkContentOutput) write(p []byte) error {
	if len(p) > output.remainingLength {
		output.hasOverflowed = true
		return common.NewError(common.ErrInternalError)
	}
	output.remainingLength -= len(p)
	return output.writer.write(p)
}

// checkComplete returns the error of the encryption that wrote the content, the internal error when the content was
// not of the announced length.
func (output *chunkContentOutput) checkComplete(encryptionError error) error {
	if output.hasOverflowed {
		return common.NewError(common.ErrInternalError)
	}
	if encryptionError != nil {
		return encryptionError
	}
	if output.remainingLength != 0 {
		return common.NewError(common.ErrInternalError)
	}
	return nil
}

// byteCounter counts the bytes written to it, to size a document before writing it.
type byteCounter struct {
	// A document held in memory has fewer bytes than an int64 counts
	byteCount int64
}

func (counter *byteCounter) Write(p []byte) (int, error) {
	counter.byteCount += int64(len(p))
	return len(p), nil
}

// flightboxFileTailSize is the encoded size of the tail of a cryptainer whose head has headSize bytes (section
// 11.1): STARTED becomes FINISHED (1 byte more), and the payload_macs of each layer goes from null to {} (same size)
// for AES_CBC, or to {"tag": <16 bytes>} (21 bytes more) for the other algorithms. This encryptor writes no
// signature, so no other late field changes.
func flightboxFileTailSize(headSize int64, payloadCipherAlgos []primitives.SymmetricCipherAlgo) int64 {
	tailSize := headSize + 1
	for _, payloadCipherAlgo := range payloadCipherAlgos {
		if payloadCipherAlgo != primitives.AESCBC {
			tailSize += taggedPayloadMACsExtraSize
		}
	}
	return tailSize
}
