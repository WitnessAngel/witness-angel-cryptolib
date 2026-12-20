// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Escaping of map keys in error locations, as the C library does since its pending fixes (C-3, design.md): a
// location is printable ASCII without spaces, and cannot be mistaken for another path.

import (
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

func TestLocationKeysAreEscaped(t *testing.T) {
	for _, test := range []struct{ key, expected string }{
		{"a.b[0] c\\d", `cryptoconf.a\x2Eb\x5B0\x5D\x20c\x5Cd`},
		{"ab\x00cd", `cryptoconf.ab\x00cd`},
		{"x\x1b[31m\x7f\xe2\x80\xa8\n", `cryptoconf.x\x1B\x5B31m\x7F\xE2\x80\xA8\x0A`},
		{"", "cryptoconf."},
		{"payload_cipher_layers", "cryptoconf.payload_cipher_layers"},
		{"!\"#$%&'()*+,-/09:;<=>?@AZ^_`az{|}~", "cryptoconf.!\"#$%&'()*+,-/09:;<=>?@AZ^_`az{|}~"},
	} {
		var location errorLocationPath
		location.pushKey("cryptoconf")
		previousLength := location.pushKey(test.key)
		if location.String() != test.expected {
			t.Errorf("key %q: location %q, expected %q", test.key, location.String(), test.expected)
		}
		location.pop(previousLength)
		if location.String() != "cryptoconf" {
			t.Errorf("key %q: %q after pop", test.key, location.String())
		}
	}
	var location errorLocationPath
	location.pushKey("a b")
	location.pushIndex(3)
	if location.String() != `a\x20b[3]` {
		t.Errorf("location %q", location.String())
	}
}

// An unknown key of a cryptoconf is reported escaped.
func TestUnknownCryptoconfKeyIsReportedEscaped(t *testing.T) {
	cryptoconf := encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "keychain_uid", Value: encoding.NewUUID(samplesRootKeychainUID)},
		encoding.MapEntry{Key: "payload_cipher_layers", Value: encoding.NewArray()},
		encoding.MapEntry{Key: "x.y\n", Value: encoding.NewNull()}))
	err := ValidateCryptoconf(cryptoconf, common.DefaultEncryptorLimits())
	assertKind(t, err, common.ErrInvalidProfile, "unknown key")
	if location := common.LocationOf(err); location != `x\x2Ey\x0A` {
		t.Fatalf("location %q", location)
	}
}
