// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// The framing of flightbox file chunks (section 4 of the flightbox file format specification): the shortest chunk
// headers, no header for an empty chunk, and the check of the content length announced, which turns a wrong
// prediction into an internal error rather than a file whose rest is unreadable.

import (
	"bytes"
	"math"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

func TestChunkHeadersAreInTheirShortestForm(t *testing.T) {
	for _, wideLength := range []uint64{1, 23, 24, 255, 256, 65535, 65536, 0xFFFFFFFF, 0x100000000} {
		if wideLength > math.MaxInt {
			continue // Not an int on 32-bit platforms
		}
		length := int(wideLength)
		destination := newRecordingDestination()
		if err := writeChunkHeader(&flightboxFileWriter{destination: destination}, length); err != nil {
			t.Fatal(err)
		}
		if header := destination.bytes(); !bytes.Equal(header, shortestByteStringHeader(length)) {
			t.Fatalf("%d bytes: header %x", length, header)
		}
	}
	destination := newRecordingDestination()
	if err := writeChunkHeader(&flightboxFileWriter{destination: destination}, 0); err != nil ||
		len(destination.events) != 0 {
		t.Fatal("a header for an empty chunk")
	}
}

func TestChunkContentOutputChecksTheAnnouncedLength(t *testing.T) {
	writer := &flightboxFileWriter{destination: newRecordingDestination()}
	// Complete
	output := chunkContentOutput{writer: writer, remainingLength: 5}
	if output.write([]byte("abc")) != nil || output.write([]byte("de")) != nil || output.checkComplete(nil) != nil {
		t.Fatal("a complete content is refused")
	}
	// Short
	output = chunkContentOutput{writer: writer, remainingLength: 5}
	if err := output.write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	assertKind(t, output.checkComplete(nil), common.ErrInternalError, "short content")
	// Beyond the announced length: nothing written, whatever the encryption returns
	destination := newRecordingDestination()
	output = chunkContentOutput{writer: &flightboxFileWriter{destination: destination}, remainingLength: 2}
	assertKind(t, output.write([]byte("abc")), common.ErrInternalError, "overflow")
	if len(destination.events) != 0 {
		t.Fatal("bytes beyond the announced length written")
	}
	assertKind(t, output.checkComplete(common.NewError(common.ErrInternalError)), common.ErrInternalError,
		"overflow, then the error of the encryption")
	// The error of the encryption comes first otherwise
	output = chunkContentOutput{writer: writer, remainingLength: 5}
	assertKind(t, output.checkComplete(common.NewError(common.ErrSinkWriteFailure)), common.ErrSinkWriteFailure,
		"encryption error")
}

// A destination that writes less than asked fails as a sink write failure.
type shortWritingDestination struct{}

func (shortWritingDestination) Write(p []byte) (int, error) { return len(p) / 2, nil }
func (shortWritingDestination) Sync() error                 { return nil }

func TestShortWritesAreSinkWriteFailures(t *testing.T) {
	encryptor, err := NewEncryptor(loadSample(t, "minimal_rsa_authenticator"),
		EncryptorOptions{FlightboxFileDestination: shortWritingDestination{}, Hooks: newHooks(1)})
	if encryptor != nil {
		t.Fatal("an encryptor")
	}
	assertKind(t, err, common.ErrSinkWriteFailure, "short write")
}
