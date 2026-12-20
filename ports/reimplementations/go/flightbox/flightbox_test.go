// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The public API over the internal packages: error kinds through errors.Is and errors.As, DecodeMetadataFromCBOR
// with each class of input, and a decoded map accepted as metadata.

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
)

func TestDecodeMetadataFromCBOR(t *testing.T) {
	limits := flightbox.DefaultEncryptorLimits()
	// {"blob": h'0102', "list": [1, -2, null, true], "uid": 37(h'00..0f')}
	uuid := flightbox.UUID{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	document := []byte("\xa3\x64blob\x42\x01\x02\x64list\x84\x01\x21\xf6\xf5\x63uid\xd8\x25\x50")
	document = append(document, uuid[:]...)
	metadata, err := flightbox.DecodeMetadataFromCBOR(document, limits)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]any{"blob": []byte{1, 2}, "list": []any{int64(1), int64(-2), nil, true}, "uid": uuid}
	if !reflect.DeepEqual(metadata, expected) {
		t.Fatalf("%#v", metadata)
	}
	// The decoded map is accepted as metadata, and is what the cryptainer holds
	encryptor, err := flightbox.NewInlineEncryptor(loadExampleProfile(t), metadata, flightbox.EncryptorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(finished.Cryptainer()["cryptainer_metadata"], expected) {
		t.Fatal("cryptainer_metadata")
	}

	for _, refused := range []struct {
		name string
		cbor string
		kind flightbox.ErrorKind
	}{
		{"not a map", "\x83\x01\x02\x03", flightbox.ErrInvalidProfile},
		{"null", "\xf6", flightbox.ErrDecodingError}, // A top-level item is a map or an array
		{"half float", "\xa1\x61k\xf9\x3c\x00", flightbox.ErrUnsupportedType},
		{"tag 0 datetime", "\xa1\x61k\xc0\x74" + "2026-01-01T00:00:00Z", flightbox.ErrUnsupportedType},
		{"truncated", "\xa1\x61k", flightbox.ErrDecodingError},
		{"trailing byte", "\xa0\x00", flightbox.ErrDecodingError},
		{"empty", "", flightbox.ErrDecodingError},
	} {
		_, err := flightbox.DecodeMetadataFromCBOR([]byte(refused.cbor), limits)
		if !errors.Is(err, refused.kind) {
			t.Errorf("%s: %v", refused.name, err)
		}
	}
	// Nesting: 64 levels at the default limit, not 65, and the configured limit applies
	nested := bytes.Repeat([]byte("\xa1\x61a"), 63)
	nested = append(nested, 0xa0)
	if _, err := flightbox.DecodeMetadataFromCBOR(nested, limits); err != nil {
		t.Fatalf("64 levels: %v", err)
	}
	tooNested := append(bytes.Repeat([]byte("\xa1\x61a"), 64), 0xa0)
	if _, err := flightbox.DecodeMetadataFromCBOR(tooNested, limits); !errors.Is(err, flightbox.ErrNestingTooDeep) {
		t.Fatalf("65 levels: %v", err)
	}
	shallowLimits, _ := flightbox.NewEncryptorLimits(8, 8, 4096)
	if _, err := flightbox.DecodeMetadataFromCBOR(nested, shallowLimits); !errors.Is(err,
		flightbox.ErrNestingTooDeep) {
		t.Fatalf("64 levels with a limit of 8: %v", err)
	}
}

func loadExampleProfile(t *testing.T) *flightbox.DeviceProfile {
	t.Helper()
	profile, err := flightbox.LoadDeviceProfile(exampleDeviceProfile(), flightbox.EncryptorLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return profile
}

func TestPublicErrorsAndProfile(t *testing.T) {
	profile := loadExampleProfile(t)
	if profile.TrusteePublicKeyCount() != 1 || profile.Limits() != flightbox.DefaultEncryptorLimits() ||
		profile.RootKeychainUID() == (flightbox.UUID{}) {
		t.Fatal("profile accessors")
	}
	_, err := flightbox.LoadDeviceProfile([]byte("\xa0"), flightbox.DefaultEncryptorLimits())
	var libraryError *flightbox.Error
	if !errors.As(err, &libraryError) || libraryError.Kind != flightbox.ErrUnsupportedFormat ||
		libraryError.Location != "device_profile_format" ||
		libraryError.Kind.StatusName() != "WA_STATUS_UNSUPPORTED_FORMAT" {
		t.Fatalf("%#v", err)
	}
	if _, err := flightbox.NewInlineEncryptor(nil, nil, flightbox.EncryptorOptions{}); !errors.Is(err,
		flightbox.ErrInvalidArgument) {
		t.Fatal(err)
	}
	if _, err := flightbox.NewEncryptorLimits(8, 65, 4096); !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Fatal("a CBOR depth of 65")
	}
	if flightbox.FormatCBOR.CryptainerSuffix() != ".crypt.cbor" ||
		flightbox.FormatExtendedJSON.CryptainerSuffix() != ".crypt.json" ||
		flightbox.DeviceProfileFormat != "flightbox_device_profile_1.0" ||
		flightbox.DefaultPayloadProcessingSliceSize != 4096 {
		t.Fatal("constants")
	}
	// An inline Extended JSON cryptainer through the public API
	encryptor, err := flightbox.NewInlineEncryptor(profile, nil, flightbox.EncryptorOptions{
		Hooks: flightbox.SystemHooks{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Write(make([]byte, 255)); err != nil {
		t.Fatal(err)
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	var cryptainer bytes.Buffer
	if _, err := finished.WriteTo(&cryptainer); err != nil || cryptainer.Bytes()[0] != '{' {
		t.Fatal("Extended JSON cryptainer")
	}
	ciphertextStruct := finished.Cryptainer()["payload_ciphertext_struct"].(map[string]any)
	if ciphertextStruct["ciphertext_location"] != "inline" || len(ciphertextStruct["ciphertext_value"].([]byte)) != 256 {
		t.Fatal("inline ciphertext")
	}
}
