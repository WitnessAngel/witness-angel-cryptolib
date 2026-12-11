// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// Review finding 2 (design.md, 2026-11-23): nil and zero values of the public types do not panic, so that
// "defer encryptor.Close()" may come before the error check of NewEncryptor.

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
)

func TestNilAndZeroValuesDoNotPanic(t *testing.T) {
	var nilEncryptor *flightbox.Encryptor
	for name, encryptor := range map[string]*flightbox.Encryptor{"nil": nilEncryptor, "zero": {}} {
		if err := encryptor.Close(); err != nil {
			t.Errorf("%s encryptor: Close: %v", name, err)
		}
		if written, err := encryptor.Write([]byte("abc")); written != 0 || !errors.Is(err, flightbox.ErrWrongState) {
			t.Errorf("%s encryptor: Write: %d, %v", name, written, err)
		}
		if read, err := encryptor.ReadFrom(strings.NewReader("abc")); read != 0 ||
			!errors.Is(err, flightbox.ErrWrongState) {
			t.Errorf("%s encryptor: ReadFrom: %d, %v", name, read, err)
		}
		if finished, err := encryptor.Finalize(); finished != nil || !errors.Is(err, flightbox.ErrWrongState) {
			t.Errorf("%s encryptor: Finalize: %v", name, err)
		}
		if err := encryptor.Close(); err != nil {
			t.Errorf("%s encryptor: second Close: %v", name, err)
		}
	}
	// The usual pattern, with a failing NewEncryptor
	func() {
		encryptor, err := flightbox.NewEncryptor(nil, flightbox.EncryptorOptions{})
		defer encryptor.Close()
		if !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("NewEncryptor(nil): %v", err)
		}
	}()

	var nilFinished *flightbox.FinishedCryptainer
	for name, finished := range map[string]*flightbox.FinishedCryptainer{"nil": nilFinished, "zero": {}} {
		var output bytes.Buffer
		if written, err := finished.WriteTo(&output); written != 0 || output.Len() != 0 ||
			!errors.Is(err, flightbox.ErrWrongState) {
			t.Errorf("%s finished cryptainer: WriteTo: %d, %v", name, written, err)
		}
		if finished.Format() != flightbox.FormatExtendedJSON || finished.Cryptainer() != nil {
			t.Errorf("%s finished cryptainer: accessors", name)
		}
	}

	var nilProfile *flightbox.DeviceProfile
	for name, profile := range map[string]*flightbox.DeviceProfile{"nil": nilProfile, "zero": {}} {
		if profile.Limits() != (flightbox.Limits{}) || profile.RootKeychainUID() != (flightbox.UUID{}) ||
			profile.TrusteePublicKeyCount() != 0 {
			t.Errorf("%s profile: accessors", name)
		}
		if _, err := flightbox.NewEncryptor(profile, flightbox.EncryptorOptions{}); !errors.Is(err,
			flightbox.ErrInvalidArgument) {
			t.Errorf("%s profile: NewEncryptor: %v", name, err)
		}
	}
}
