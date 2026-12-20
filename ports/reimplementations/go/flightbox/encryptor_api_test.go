// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The members shared with the other implementations (capability flightbox-encryptor-api): the two creation
// functions, the encryptor getters in every state, the finished cryptainer's format and suffix, and the one-call
// helper, which gives the bytes of the streaming calls.

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func checkGetters(t *testing.T, step string, encryptor *flightbox.Encryptor, format flightbox.DocumentFormat,
	isOffloaded bool) {
	t.Helper()
	if encryptor.DocumentFormat() != format || encryptor.IsOffloaded() != isOffloaded {
		t.Errorf("%s: DocumentFormat %v, IsOffloaded %v", step, encryptor.DocumentFormat(), encryptor.IsOffloaded())
	}
}

func TestEncryptorGettersInEveryState(t *testing.T) {
	profile := loadExampleProfile(t)
	for _, variant := range []struct {
		name        string
		format      flightbox.DocumentFormat
		isOffloaded bool
		suffix      string
	}{
		{"inline JSON", flightbox.FormatExtendedJSON, false, ".crypt.json"},
		{"offloaded CBOR", flightbox.FormatCBOR, true, ".crypt.cbor"},
	} {
		create := func(payloadWriter io.Writer) *flightbox.Encryptor {
			options := flightbox.EncryptorOptions{DocumentFormat: variant.format}
			var encryptor *flightbox.Encryptor
			var err error
			if variant.isOffloaded {
				encryptor, err = flightbox.NewOffloadedEncryptor(profile, nil, payloadWriter, options)
			} else {
				encryptor, err = flightbox.NewInlineEncryptor(profile, nil, options)
			}
			if err != nil {
				t.Fatalf("%s: %v", variant.name, err)
			}
			return encryptor
		}

		var payload bytes.Buffer
		encryptor := create(&payload)
		checkGetters(t, variant.name+" created", encryptor, variant.format, variant.isOffloaded)
		if _, err := encryptor.Write([]byte("some payload")); err != nil {
			t.Fatal(err)
		}
		checkGetters(t, variant.name+" written", encryptor, variant.format, variant.isOffloaded)
		finished, err := encryptor.FinalizeCryptainer()
		if err != nil {
			t.Fatal(err)
		}
		checkGetters(t, variant.name+" finalized", encryptor, variant.format, variant.isOffloaded)
		if finished.DocumentFormat() != variant.format || finished.CryptainerSuffix() != variant.suffix {
			t.Errorf("%s: finished cryptainer %v %q", variant.name, finished.DocumentFormat(),
				finished.CryptainerSuffix())
		}
		_ = encryptor.Close()
		checkGetters(t, variant.name+" closed after finalization", encryptor, variant.format, variant.isOffloaded)

		closed := create(&payload)
		_ = closed.Close()
		checkGetters(t, variant.name+" closed", closed, variant.format, variant.isOffloaded)

		if variant.isOffloaded {
			failed := create(failingWriter{})
			if _, err := failed.Write(make([]byte, 100000)); !errors.Is(err, flightbox.ErrSinkWriteFailure) {
				t.Fatalf("%s: %v", variant.name, err)
			}
			checkGetters(t, variant.name+" failed", failed, variant.format, variant.isOffloaded)
		}
	}
}

func TestOffloadedEncryptorNeedsAPayloadWriter(t *testing.T) {
	encryptor, err := flightbox.NewOffloadedEncryptor(loadExampleProfile(t), nil, nil, flightbox.EncryptorOptions{})
	if encryptor != nil || !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Fatalf("%v %v", encryptor, err)
	}
	// The creation functions check the same options
	for _, options := range []flightbox.EncryptorOptions{{DocumentFormat: 2}, {PayloadProcessingSliceSize: 17}} {
		if _, err := flightbox.NewOffloadedEncryptor(loadExampleProfile(t), nil, &bytes.Buffer{},
			options); !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("%+v: %v", options, err)
		}
		if _, err := flightbox.NewInlineEncryptor(loadExampleProfile(t), nil, options); !errors.Is(err,
			flightbox.ErrInvalidArgument) {
			t.Errorf("%+v: %v", options, err)
		}
	}
}

// Scenario "Same bytes as the streaming calls" of the capability flightbox-encryptor-api.
func TestOneCallHelperGivesTheBytesOfTheStreamingCalls(t *testing.T) {
	profile := loadExampleProfile(t)
	payload := bytes.Repeat([]byte("0123456789abcdef-"), 1000)
	metadata := map[string]any{"device_id": "fb-07", "sequence": int64(42)}
	for _, format := range []flightbox.DocumentFormat{flightbox.FormatExtendedJSON, flightbox.FormatCBOR} {
		newOptions := func() flightbox.EncryptorOptions {
			return flightbox.EncryptorOptions{DocumentFormat: format,
				Hooks: testsupport.NewDeterministicHooks(7, testsupport.DefaultTime)}
		}
		document, err := flightbox.EncryptPayloadInOneCall(profile, metadata, payload, newOptions())
		if err != nil {
			t.Fatal(err)
		}

		encryptor, err := flightbox.NewInlineEncryptor(profile, metadata, newOptions())
		if err != nil {
			t.Fatal(err)
		}
		for offset := 0; offset < len(payload); offset += 1000 {
			if _, err := encryptor.Write(payload[offset:min(offset+1000, len(payload))]); err != nil {
				t.Fatal(err)
			}
		}
		finished, err := encryptor.FinalizeCryptainer()
		if err != nil {
			t.Fatal(err)
		}
		var streamed bytes.Buffer
		if _, err := finished.WriteTo(&streamed); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(document, streamed.Bytes()) {
			t.Fatalf("%v: the one-call document differs from the streamed one", format)
		}
		if format == flightbox.FormatCBOR && document[0] == '{' || format == flightbox.FormatExtendedJSON &&
			document[0] != '{' {
			t.Fatalf("%v: document format", format)
		}
	}
	// Its errors are those of the calls it makes
	if _, err := flightbox.EncryptPayloadInOneCall(profile, []any{}, payload, flightbox.EncryptorOptions{}); !errors.Is(
		err, flightbox.ErrInvalidProfile) {
		t.Fatalf("metadata that is not a map: %v", err)
	}
	if _, err := flightbox.EncryptPayloadInOneCall(profile, nil, payload, flightbox.EncryptorOptions{
		MaxInlineCiphertextSize: 16}); !errors.Is(err, flightbox.ErrOutOfMemory) {
		t.Fatalf("ciphertext beyond MaxInlineCiphertextSize: %v", err)
	}
}
