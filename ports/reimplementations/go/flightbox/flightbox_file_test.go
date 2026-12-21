// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The flightbox file encryptor of the public API (capability go-flightbox-encryptor, requirement "Flightbox file
// destination in Go"): an *os.File as destination, the getters, the finished cryptainer, and a failing Sync. The
// framing, the commits and the failures at each point are tested in internal/core.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
)

// flightboxFileLabel are the first bytes of a flightbox file.
var flightboxFileLabel = []byte{0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52}

// syncBuffer is an in-memory flightbox file destination, counting the calls of Sync, which fails from the call
// failingSync on (never when 0).
type syncBuffer struct {
	bytes.Buffer
	syncCount   int
	failingSync int
}

func (buffer *syncBuffer) Sync() error {
	buffer.syncCount++
	if buffer.failingSync != 0 && buffer.syncCount >= buffer.failingSync {
		return errors.New("storage device gone")
	}
	return nil
}

// encryptFlightboxFileInPieces returns the flightbox file of payload, given to Write in pieces of pieceSize.
func encryptFlightboxFileInPieces(t *testing.T, profile *flightbox.DeviceProfile, metadata any, payload []byte,
	pieceSize int, options flightbox.EncryptorOptions) []byte {
	t.Helper()
	var destination syncBuffer
	encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, metadata, &destination, options)
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	for start := 0; start < len(payload); start += pieceSize {
		if _, err := encryptor.Write(payload[start:min(start+pieceSize, len(payload))]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatal(err)
	}
	if destination.syncCount != 2 {
		t.Fatalf("%d commits", destination.syncCount)
	}
	return destination.Bytes()
}

// Scenario "File as destination", with the getters and the finished cryptainer of a flightbox file encryptor.
func TestFlightboxFileEncryptorWritesToAFile(t *testing.T) {
	profile := loadExampleProfile(t)
	metadata := map[string]any{"device_id": "fb-07"}
	payload := bytes.Repeat([]byte("a recording "), 3000)
	path := filepath.Join(t.TempDir(), "clip.flightbox")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, metadata, file, deterministicOptions(0))
	if err != nil {
		t.Fatal(err)
	}
	if !encryptor.IsFlightboxFile() || !encryptor.IsOffloaded() || encryptor.DocumentFormat() != flightbox.FormatCBOR {
		t.Fatal("getters after creation")
	}
	for start := 0; start < len(payload); start += 1000 {
		if _, err := encryptor.Write(payload[start:min(start+1000, len(payload))]); err != nil {
			t.Fatal(err)
		}
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	if err := encryptor.Close(); err != nil {
		t.Fatal(err)
	}
	if !encryptor.IsFlightboxFile() || !encryptor.IsOffloaded() || encryptor.DocumentFormat() != flightbox.FormatCBOR {
		t.Fatal("getters after closing")
	}
	if finished.DocumentFormat() != flightbox.FormatCBOR || finished.CryptainerSuffix() != flightbox.FlightboxFileSuffix ||
		finished.Cryptainer() == nil {
		t.Fatalf("finished cryptainer %v %q", finished.DocumentFormat(), finished.CryptainerSuffix())
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	content := readTestFile(t, path)
	if !bytes.HasPrefix(content, flightboxFileLabel) {
		t.Fatal("label")
	}
	// The file holds what an in-memory destination gets for the same calls; the tail is the finished document
	if expected := encryptFlightboxFileInPieces(t, profile, metadata, payload, 1000,
		deterministicOptions(flightbox.FormatCBOR)); !bytes.Equal(content, expected) {
		t.Fatal("file content")
	}
	var tail bytes.Buffer
	if _, err := finished.WriteTo(&tail); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(content, tail.Bytes()) {
		t.Fatal("the file does not end with the finished document")
	}

	// A flightbox file is the tail of an offloaded WA-CBOR cryptainer of the same random draws
	var payloadCiphertext, offloadedDocument bytes.Buffer
	offloaded, err := flightbox.NewOffloadedEncryptor(profile, metadata, &payloadCiphertext,
		deterministicOptions(flightbox.FormatCBOR))
	if err != nil {
		t.Fatal(err)
	}
	defer offloaded.Close()
	if _, err := offloaded.Write(payload); err != nil {
		t.Fatal(err)
	}
	offloadedFinished, err := offloaded.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offloadedFinished.WriteTo(&offloadedDocument); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tail.Bytes(), offloadedDocument.Bytes()) {
		t.Fatal("the tail differs from the offloaded cryptainer")
	}
}

// Scenario "Sync failure": the sink write failure error, then the wrong state error for every later call.
func TestFlightboxFileEncryptorSyncFailure(t *testing.T) {
	profile := loadExampleProfile(t)
	// At creation (the commit of the head): no encryptor
	destination := &syncBuffer{failingSync: 1}
	encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, nil, destination, flightbox.EncryptorOptions{})
	if encryptor != nil || !errors.Is(err, flightbox.ErrSinkWriteFailure) {
		t.Fatalf("creation: %v", err)
	}
	// At finalization
	destination = &syncBuffer{failingSync: 2}
	encryptor, err = flightbox.NewFlightboxFileEncryptor(profile, nil, destination, flightbox.EncryptorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer encryptor.Close()
	if _, err := encryptor.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if finished, err := encryptor.FinalizeCryptainer(); finished != nil ||
		!errors.Is(err, flightbox.ErrSinkWriteFailure) {
		t.Fatalf("finalization: %v", err)
	}
	if _, err := encryptor.Write([]byte("more")); !errors.Is(err, flightbox.ErrWrongState) {
		t.Fatalf("Write after the failure: %v", err)
	}
	if _, err := encryptor.FinalizeCryptainer(); !errors.Is(err, flightbox.ErrWrongState) {
		t.Fatalf("FinalizeCryptainer after the failure: %v", err)
	}
	written := destination.Len()
	if err := encryptor.Close(); err != nil || destination.Len() != written || destination.syncCount != 2 {
		t.Fatalf("Close after the failure: %v", err)
	}
}

func TestFlightboxFileEncryptorRefusesInvalidArguments(t *testing.T) {
	profile := loadExampleProfile(t)
	if encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, nil, nil, flightbox.EncryptorOptions{}); encryptor !=
		nil || !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Fatalf("nil destination: %v", err)
	}
	var destination syncBuffer
	if encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, nil, &destination,
		flightbox.EncryptorOptions{DocumentFormat: 2}); encryptor != nil || !errors.Is(err, flightbox.ErrInvalidArgument) ||
		destination.Len() != 0 {
		t.Fatalf("invalid format: %v", err)
	}
	if encryptor, err := flightbox.NewFlightboxFileEncryptor(nil, nil, &destination,
		flightbox.EncryptorOptions{}); encryptor != nil || !errors.Is(err, flightbox.ErrInvalidArgument) ||
		destination.Len() != 0 {
		t.Fatalf("nil profile: %v", err)
	}
}
