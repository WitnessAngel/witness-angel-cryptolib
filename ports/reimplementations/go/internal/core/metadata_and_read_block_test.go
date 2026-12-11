// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// From the review of 2026-11-23 (design.md): typed nil metadata, the node count of metadata, and the read block
// cleared whole when ReadFrom fails.

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

// A nil map[string]any is no metadata, as an untyped nil: the same cryptainer, with null metadata. Nested nil
// containers are empty ones.
func TestTypedNilMetadataIsNoMetadata(t *testing.T) {
	profile := loadSample(t, "minimal_rsa_authenticator")
	for _, format := range bothFormats {
		untyped := mustEncryptPayload(t, newHooks(95), profile, encryptionSettings{format: format}, []byte("abc"))
		typed := mustEncryptPayload(t, newHooks(95), profile,
			encryptionSettings{format: format, metadata: map[string]any(nil)}, []byte("abc"))
		if !mustPath(t, typed.cryptainer, "cryptainer_metadata").IsNull() ||
			!bytes.Equal(typed.cryptainerBytes, untyped.cryptainerBytes) {
			t.Fatalf("%v: a nil map[string]any is not the same as no metadata", format)
		}
		nested := mustEncryptPayload(t, newHooks(95), profile, encryptionSettings{format: format,
			metadata: map[string]any{"m": map[string]any(nil), "s": []any(nil), "b": []byte(nil)}}, []byte("abc"))
		expected := encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "b", Value: encoding.NewBytes([]byte{})},
			encoding.MapEntry{Key: "m", Value: encoding.NewEmptyMapValue()},
			encoding.MapEntry{Key: "s", Value: encoding.NewArray()},
		))
		if !mustPath(t, nested.cryptainer, "cryptainer_metadata").Equal(expected) {
			t.Fatalf("%v: nested nil containers are not empty ones", format)
		}
	}
}

// Shared sub-trees standing for 2^40 nodes are refused with the out-of-memory error, before any random draw.
func TestMetadataNodeCountIsCheckedBeforeAnyRandomDraw(t *testing.T) {
	profile := loadSample(t, "minimal_rsa_authenticator")
	var shared any = "x"
	for range 40 {
		shared = map[string]any{"l": shared, "r": shared}
	}
	hooks := newHooks(96)
	_, err := NewEncryptor(profile, EncryptorOptions{Metadata: map[string]any{"tree": shared}, Hooks: hooks})
	assertKind(t, err, common.ErrOutOfMemory, "shared sub-trees")
	if hooks.CallCount != 0 || hooks.ClockCallCount != 0 {
		t.Fatal("hooks called before the metadata checks")
	}
}

// chunkedReader returns the given lengths of payload, one per Read, then io.EOF.
type chunkedReader struct {
	lengths []int
}

func (reader *chunkedReader) Read(p []byte) (int, error) {
	if len(reader.lengths) == 0 {
		return 0, io.EOF
	}
	length := min(reader.lengths[0], len(p))
	reader.lengths = reader.lengths[1:]
	for index := range length {
		p[index] = byte(index%251 + 1) // Never zero, so that a remnant is visible
	}
	return length, nil
}

// Review finding 5: when the encryption of a read fails, the whole read block is cleared, the bytes of an earlier
// and longer read beyond the failed one included; so it is after a reader failure.
func TestReadFromFailureClearsTheWholeReadBlock(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	// A full read of 4096 bytes is encrypted and written; the second read, of 4000 bytes, fails at the sink
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(97),
		PayloadSink: &limitedWriter{capacity: 4096 + 200, err: errSinkBroken}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = encryptor.ReadFrom(&chunkedReader{lengths: []int{4096, 4000}})
	if !errors.Is(err, errSinkBroken) {
		t.Fatalf("the sink did not fail the second read: %v", err)
	}
	if len(encryptor.readBlock) != 4096 || !isZero(encryptor.readBlock) {
		t.Fatal("plaintext left in the read block after an encryption failure")
	}
	// A reader failure after a full read
	encryptor, err = NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(97), PayloadSink: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	_, err = encryptor.ReadFrom(io.MultiReader(&chunkedReader{lengths: []int{4096}}, failingReader{}))
	if !errors.Is(err, errReaderBroken) || !isZero(encryptor.readBlock) {
		t.Fatalf("plaintext left in the read block after a reader failure: %v", err)
	}
}
