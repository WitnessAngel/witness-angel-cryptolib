// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Device profile loading and cryptoconf validation over the samples of the C library's unit tests: valid profiles
// (exported from the compatibility corpus or built by hand) and one invalid profile per rule of the
// flightbox-device-profile specification, each with its expected error kind and location.

import (
	"errors"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

func TestEverySampleHasItsExpectedOutcome(t *testing.T) {
	validCount := 0
	seenKinds := map[common.ErrorKind]bool{}
	for _, sample := range deviceProfileSamples(t) {
		profile, err := LoadDeviceProfile(sample.CBOR, common.DefaultEncryptorLimits())
		if err == nil {
			if sample.ExpectedStatus != "WA_STATUS_OK" {
				t.Errorf("sample %s was accepted, expected %s", sample.Name, sample.ExpectedStatus)
				continue
			}
			if profile.TrusteePublicKeyCount() != sample.ExpectedKeyEntryCount {
				t.Errorf("sample %s: %d key entries, expected %d", sample.Name, profile.TrusteePublicKeyCount(),
					sample.ExpectedKeyEntryCount)
			}
			if !isMap(profile.Cryptoconf()) {
				t.Errorf("sample %s: the cryptoconf is not a map", sample.Name)
			}
			if uid := profile.Cryptoconf().Get("keychain_uid"); uid == nil || uid.Kind != encoding.KindUUID ||
				uid.UUID != profile.RootKeychainUID() {
				t.Errorf("sample %s: root keychain uid", sample.Name)
			}
			validCount++
			continue
		}
		var libraryError *common.Error
		if !errors.As(err, &libraryError) {
			t.Fatalf("sample %s: %T is not a library error", sample.Name, err)
		}
		statusName := libraryError.Kind.StatusName()
		if statusName != sample.ExpectedStatus &&
			(sample.AlternativeStatus == nil || statusName != *sample.AlternativeStatus) {
			t.Errorf("sample %s: %s at %q, expected %s", sample.Name, statusName, libraryError.Location,
				sample.ExpectedStatus)
		}
		// A null location is not checked (several are acceptable)
		if sample.ExpectedLocation != nil && libraryError.Location != *sample.ExpectedLocation {
			t.Errorf("sample %s: location %q, expected %q", sample.Name, libraryError.Location,
				*sample.ExpectedLocation)
		}
		if common.LocationOf(err) != libraryError.Location {
			t.Errorf("sample %s: LocationOf", sample.Name)
		}
		seenKinds[libraryError.Kind] = true
	}
	if validCount < 19 {
		t.Errorf("only %d valid samples", validCount)
	}
	for _, kind := range []common.ErrorKind{common.ErrUnsupportedFormat, common.ErrDecodingError,
		common.ErrInvalidProfile, common.ErrUnsupportedType, common.ErrUnsupportedSignature,
		common.ErrMissingPublicKey, common.ErrKeyConstraintViolation, common.ErrNestingTooDeep} {
		if !seenKinds[kind] {
			t.Errorf("no sample is rejected with %s", kind.StatusName())
		}
	}
}

func TestLimitsAreThoseGivenAtLoading(t *testing.T) {
	cbor := sampleCBOR(t, "rsa_4096_bits")
	if _, err := LoadDeviceProfile(cbor, common.DefaultEncryptorLimits()); err != nil {
		t.Fatal(err)
	}
	// A lower RSA bound refuses the 4096-bit key
	limits, err := common.NewEncryptorLimits(8, 64, 3072)
	if err != nil {
		t.Fatal(err)
	}
	_, err = LoadDeviceProfile(cbor, limits)
	assertKind(t, err, common.ErrKeyConstraintViolation, "RSA bound")
	if common.LocationOf(err) != "trustee_public_keys[0]" {
		t.Errorf("location %q", common.LocationOf(err))
	}

	// Nine nested key cipher layers pass with a limit of 9 (and then fail on something else or load)
	cbor = sampleCBOR(t, "key_cipher_nesting_9_levels")
	_, err = LoadDeviceProfile(cbor, common.DefaultEncryptorLimits())
	assertKind(t, err, common.ErrNestingTooDeep, "nesting of 9 levels")
	limits, _ = common.NewEncryptorLimits(9, 64, 4096)
	profile, err := LoadDeviceProfile(cbor, limits)
	if err == nil && profile.Limits() != limits {
		t.Error("limits of the profile")
	}
	if err != nil && common.KindOf(err) == common.ErrNestingTooDeep {
		t.Errorf("nesting of 9 levels with a limit of 9: %v", err)
	}

	// A lower CBOR depth refuses a profile that the default one accepts
	cbor = sampleCBOR(t, "nested_all_layer_kinds")
	if _, err := LoadDeviceProfile(cbor, common.DefaultEncryptorLimits()); err != nil {
		t.Fatal(err)
	}
	limits, _ = common.NewEncryptorLimits(8, 8, 4096)
	_, err = LoadDeviceProfile(cbor, limits)
	assertKind(t, err, common.ErrNestingTooDeep, "CBOR depth of 8")

	// The zero limits are the default ones
	profile, err = LoadDeviceProfile(cbor, common.EncryptorLimits{})
	if err != nil || profile.Limits().MaxCBORNestingDepth() != 64 {
		t.Errorf("zero limits: %v", err)
	}
}

func TestAProfileIsReusableAndKeepsItsDocument(t *testing.T) {
	if DeviceProfileFormat != "flightbox_device_profile_1.0" {
		t.Fatal(DeviceProfileFormat)
	}
	profile := loadSample(t, "nested_all_layer_kinds")
	if layers := profile.Cryptoconf().Get("payload_cipher_layers"); !isArray(layers) || len(layers.Items) != 2 {
		t.Fatal("payload cipher layers")
	}
	if profile.TrusteePublicKeyCount() != 5 {
		t.Fatalf("%d key entries", profile.TrusteePublicKeyCount())
	}
	// Creations do not modify the cryptoconf of the profile
	before := profile.Cryptoconf().Clone()
	for _, format := range bothFormats {
		mustEncryptPayload(t, newHooks(1), profile, encryptionSettings{format: format}, buildPayload(10))
	}
	if !profile.Cryptoconf().Equal(before) {
		t.Fatal("the cryptoconf of the profile was modified")
	}
}

// The scenario "Error location" of the specification: a missing public key is reported at its layer.
func TestMissingPublicKeyLocation(t *testing.T) {
	for _, sample := range deviceProfileSamples(t) {
		if sample.ExpectedStatus != "WA_STATUS_MISSING_PUBLIC_KEY" {
			continue
		}
		_, err := LoadDeviceProfile(sample.CBOR, common.DefaultEncryptorLimits())
		if !errors.Is(err, common.ErrMissingPublicKey) {
			t.Fatalf("sample %s: %v", sample.Name, err)
		}
		if sample.ExpectedLocation != nil && *sample.ExpectedLocation == "" {
			t.Fatalf("sample %s: a missing public key without location", sample.Name)
		}
	}
}

func TestValidateCryptoconfAppliesTheNestingLimit(t *testing.T) {
	// A cryptoconf of one payload layer whose key goes through shared secrets nested n levels
	nestedCryptoconf := func(levelCount int) *encoding.Value {
		trustee := encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "trustee_type", Value: encoding.NewText("local_keyfactory")}))
		layers := encoding.NewArray(encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "key_cipher_algo", Value: encoding.NewText("RSA_OAEP")},
			encoding.MapEntry{Key: "key_cipher_trustee", Value: trustee})))
		for level := 1; level < levelCount; level++ {
			shard := encoding.NewMapValue(encoding.NewMap(encoding.MapEntry{Key: "key_cipher_layers", Value: layers}))
			layers = encoding.NewArray(encoding.NewMapValue(encoding.NewMap(
				encoding.MapEntry{Key: "key_cipher_algo", Value: encoding.NewText(SharedSecretAlgoMarker)},
				encoding.MapEntry{Key: "key_shared_secret_shards", Value: encoding.NewArray(shard)},
				encoding.MapEntry{Key: "key_shared_secret_threshold", Value: encoding.NewInteger(1)})))
		}
		return encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "keychain_uid", Value: encoding.NewUUID(samplesRootKeychainUID)},
			encoding.MapEntry{Key: "payload_cipher_layers", Value: encoding.NewArray(encoding.NewMapValue(
				encoding.NewMap(
					encoding.MapEntry{Key: "key_cipher_layers", Value: layers},
					encoding.MapEntry{Key: "payload_cipher_algo", Value: encoding.NewText("AES_CBC")},
					encoding.MapEntry{Key: "payload_ciphertext_signatures", Value: encoding.NewArray()},
				)))},
		))
	}
	if err := ValidateCryptoconf(nestedCryptoconf(8), common.DefaultEncryptorLimits()); err != nil {
		t.Fatalf("8 levels: %v", err)
	}
	err := ValidateCryptoconf(nestedCryptoconf(9), common.DefaultEncryptorLimits())
	assertKind(t, err, common.ErrNestingTooDeep, "9 levels")
	limits, _ := common.NewEncryptorLimits(9, 64, 4096)
	if err := ValidateCryptoconf(nestedCryptoconf(9), limits); err != nil {
		t.Fatalf("9 levels with a limit of 9: %v", err)
	}
}

// An empty list of shards is the fault, reported at the list whatever the threshold, as the C library does since
// its pending fixes (C-17, design.md): previously, the threshold was reported, as above the shard count.
func TestAnEmptyShardListIsReportedAtTheList(t *testing.T) {
	for _, threshold := range []int64{0, 1, 2} {
		cryptoconf := encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "keychain_uid", Value: encoding.NewUUID(samplesRootKeychainUID)},
			encoding.MapEntry{Key: "payload_cipher_layers", Value: encoding.NewArray(encoding.NewMapValue(
				encoding.NewMap(
					encoding.MapEntry{Key: "key_cipher_layers", Value: encoding.NewArray(encoding.NewMapValue(
						encoding.NewMap(
							encoding.MapEntry{Key: "key_cipher_algo", Value: encoding.NewText(SharedSecretAlgoMarker)},
							encoding.MapEntry{Key: "key_shared_secret_shards", Value: encoding.NewArray()},
							encoding.MapEntry{Key: "key_shared_secret_threshold",
								Value: encoding.NewInteger(threshold)})))},
					encoding.MapEntry{Key: "payload_cipher_algo", Value: encoding.NewText("AES_CBC")},
					encoding.MapEntry{Key: "payload_ciphertext_signatures", Value: encoding.NewArray()},
				)))},
		))
		err := ValidateCryptoconf(cryptoconf, common.DefaultEncryptorLimits())
		assertKind(t, err, common.ErrInvalidProfile, "empty shard list")
		expected := "payload_cipher_layers[0].key_cipher_layers[0].key_shared_secret_shards"
		if location := common.LocationOf(err); location != expected {
			t.Errorf("threshold %d: location %q, expected %q", threshold, location, expected)
		}
	}
}
