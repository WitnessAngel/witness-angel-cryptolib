// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Fuzz target of the device profile loader (design D14), seeded with the device profile samples and the WA-CBOR
// specification vectors: every input ends in a loaded profile or a library error, never in a panic.

import (
	"errors"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func FuzzDeviceProfileLoader(f *testing.F) {
	for _, sample := range deviceProfileSamples(f) {
		f.Add([]byte(sample.CBOR))
	}
	vectors, err := testsupport.LoadWACBORSpecificationVectors()
	if err != nil {
		f.Fatal(err)
	}
	for _, vector := range vectors {
		f.Add([]byte(vector.CBOR))
	}
	f.Fuzz(func(t *testing.T, cbor []byte) {
		profile, err := LoadDeviceProfile(cbor, common.DefaultEncryptorLimits())
		if err != nil {
			var libraryError *common.Error
			if !errors.As(err, &libraryError) || common.KindOf(err) == 0 {
				t.Fatalf("not a library error: %v", err)
			}
			return
		}
		if !isMap(profile.Cryptoconf()) || !isArray(profile.Cryptoconf().Get("payload_cipher_layers")) {
			t.Fatal("a loaded profile without payload cipher layers")
		}
		if uid := profile.Cryptoconf().Get("keychain_uid"); uid == nil || uid.UUID != profile.RootKeychainUID() {
			t.Fatal("a loaded profile without its root keychain uid")
		}
		// Every layer of a loaded profile resolves to a public key
		var location errorLocationPath
		if kind := profile.resolveAllLayers(&location); kind != ok {
			t.Fatalf("unresolved layer at %s", location.String())
		}
	})
}
