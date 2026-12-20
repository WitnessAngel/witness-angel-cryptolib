// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

import (
	"errors"
	"fmt"
	"io"
	"math"
	"testing"
)

func TestEveryKindHasTheStatusNameOfTheCLibrary(t *testing.T) {
	expected := []string{
		"WA_STATUS_INVALID_ARGUMENT", "WA_STATUS_UNSUPPORTED_FORMAT", "WA_STATUS_DECODING_ERROR",
		"WA_STATUS_INVALID_PROFILE", "WA_STATUS_UNSUPPORTED_TYPE", "WA_STATUS_UNSUPPORTED_FEATURE",
		"WA_STATUS_UNSUPPORTED_SIGNATURE", "WA_STATUS_UNSUPPORTED_ALGORITHM", "WA_STATUS_MISSING_PUBLIC_KEY",
		"WA_STATUS_KEY_CONSTRAINT_VIOLATION", "WA_STATUS_NESTING_TOO_DEEP", "WA_STATUS_OUT_OF_MEMORY",
		"WA_STATUS_RANDOMNESS_FAILURE", "WA_STATUS_CRYPTO_BACKEND_FAILURE", "WA_STATUS_SINK_WRITE_FAILURE",
		"WA_STATUS_WRONG_STATE", "WA_STATUS_INTERNAL_ERROR",
	}
	if len(AllErrorKinds) != len(expected) {
		t.Fatalf("%d kinds", len(AllErrorKinds))
	}
	descriptions := map[string]bool{}
	for index, kind := range AllErrorKinds {
		if kind.StatusName() != expected[index] {
			t.Errorf("kind %d: %s, expected %s", kind, kind.StatusName(), expected[index])
		}
		if kind.Error() == "" || descriptions[kind.Error()] {
			t.Errorf("kind %d: description %q empty or repeated", kind, kind.Error())
		}
		descriptions[kind.Error()] = true
	}
	if ErrInvalidProfile.Error() != "invalid device profile, cryptoconf or metadata" {
		t.Error(ErrInvalidProfile.Error())
	}
	if ErrorKind(0).StatusName() != "WA_STATUS_INTERNAL_ERROR" || ErrorKind(99).Error() != "internal error" {
		t.Error("invalid kinds")
	}
}

func TestErrorsIsAndAs(t *testing.T) {
	located := NewErrorAt(ErrMissingPublicKey, "cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]")
	wrapped := fmt.Errorf("loading: %w", located)
	if !errors.Is(wrapped, ErrMissingPublicKey) || errors.Is(wrapped, ErrInvalidProfile) {
		t.Error("errors.Is on the kind")
	}
	var asError *Error
	if !errors.As(wrapped, &asError) || asError.Location != located.Location || asError.Kind != ErrMissingPublicKey {
		t.Error("errors.As")
	}
	// The text layout "WA_STATUS_<NAME>: <description> (at <location>): <detail>"
	if located.Error() != "WA_STATUS_MISSING_PUBLIC_KEY: no public key entry matches a key cipher layer "+
		"(at cryptoconf.payload_cipher_layers[0].key_cipher_layers[1])" {
		t.Error(located.Error())
	}
	cause := io.ErrShortWrite
	sinkError := WrapError(ErrSinkWriteFailure, cause)
	if !errors.Is(sinkError, cause) || !errors.Is(sinkError, ErrSinkWriteFailure) || errors.Unwrap(sinkError) != cause {
		t.Error("wrapping")
	}
	if sinkError.Error() != "WA_STATUS_SINK_WRITE_FAILURE: "+ErrSinkWriteFailure.Error()+": short write" {
		t.Error(sinkError.Error())
	}
	if text := NewError(ErrWrongState).Error(); text != "WA_STATUS_WRONG_STATE: "+ErrWrongState.Error() {
		t.Error(text)
	}
	if text := (&Error{Kind: ErrInvalidProfile, Location: "metadata", Err: cause}).Error(); text !=
		"WA_STATUS_INVALID_PROFILE: invalid device profile, cryptoconf or metadata (at metadata): short write" {
		t.Error(text)
	}
	if text := NewError(ErrorKind(99)).Error(); text != "WA_STATUS_INTERNAL_ERROR: internal error" {
		t.Error(text)
	}
	if KindOf(wrapped) != ErrInternalError || KindOf(located) != ErrMissingPublicKey || KindOf(ErrWrongState) != ErrWrongState {
		t.Error("KindOf")
	}
}

func TestEncryptorLimits(t *testing.T) {
	defaults := DefaultEncryptorLimits()
	if defaults.MaxKeyCipherNestingDepth() != 8 || defaults.MaxCBORNestingDepth() != 64 || defaults.MaxRSAModulusBits() != 4096 {
		t.Errorf("%+v", defaults)
	}
	if (EncryptorLimits{}).MaxCBORNestingDepth() != 64 {
		t.Error("zero limits are not the defaults")
	}
	if limits, err := NewEncryptorLimits(8, 64, 4096); err != nil || limits != defaults {
		t.Error(err)
	}
	if _, err := NewEncryptorLimits(8, 65, 4096); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("a CBOR depth of 65: %v", err)
	}
	for _, values := range [][3]int{{0, 64, 4096}, {65, 64, 4096}, {8, 7, 4096}, {8, 64, 2040}, {8, 64, 8200}, {8, 64, 4092}} {
		if _, err := NewEncryptorLimits(values[0], values[1], values[2]); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%v accepted", values)
		}
	}
	for _, values := range [][3]int{{1, 8, 2048}, {64, 64, 8192}} {
		if _, err := NewEncryptorLimits(values[0], values[1], values[2]); err != nil {
			t.Errorf("%v refused", values)
		}
	}
}

func TestFormatsAndSystemHooks(t *testing.T) {
	if FormatCBOR.CryptainerSuffix() != ".crypt.cbor" || FormatExtendedJSON.CryptainerSuffix() != ".crypt.json" {
		t.Error("suffixes")
	}
	var hooks PlatformHooks = SystemHooks{}
	first := make([]byte, 32)
	second := make([]byte, 32)
	if hooks.FillRandom(first) != nil || hooks.FillRandom(second) != nil || string(first) == string(second) {
		t.Error("system randomness")
	}
	if now, ok := hooks.UnixTimeInTenThousandthsOfSecond(); !ok || now < 17672256000000 {
		t.Errorf("system clock %d", now)
	}
}

// Sizes computed from caller and profile lengths: the checked operations refuse what an int cannot hold, on 32-bit
// platforms as on 64-bit ones.
func TestCheckedArithmeticRefusesOverflowsAndNegativeOperands(t *testing.T) {
	sums := []struct {
		a, b, sum int
		fits      bool
	}{
		{0, 0, 0, true}, {1, 2, 3, true}, {math.MaxInt - 16, 16, math.MaxInt, true}, {math.MaxInt - 15, 16, 0, false},
		{math.MaxInt, 1, 0, false}, {-1, 1, 0, false}, {1, -1, 0, false},
	}
	for _, sample := range sums {
		if sum, fits := CheckedAdd(sample.a, sample.b); sum != sample.sum || fits != sample.fits {
			t.Errorf("CheckedAdd(%d, %d) = %d, %v", sample.a, sample.b, sum, fits)
		}
	}
	products := []struct {
		a, b, product int
		fits          bool
	}{
		{0, math.MaxInt, 0, true}, {math.MaxInt, 0, 0, true}, {3, 7, 21, true}, {1, math.MaxInt, math.MaxInt, true},
		{math.MaxInt / 32, 32, math.MaxInt / 32 * 32, true}, {math.MaxInt/32 + 1, 32, 0, false},
		{65537, math.MaxInt/65536 + 1, 0, false}, {2, math.MaxInt/2 + 1, 0, false}, {-1, 1, 0, false},
		{1, -1, 0, false},
	}
	for _, sample := range products {
		if product, fits := CheckedMul(sample.a, sample.b); product != sample.product || fits != sample.fits {
			t.Errorf("CheckedMul(%d, %d) = %d, %v", sample.a, sample.b, product, fits)
		}
	}
}
