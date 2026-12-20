// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

import (
	"crypto/fips140"
	"runtime"
	"slices"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
)

// Version is the version of the library, bumped by hand: a unit test checks that the README states the same.
const Version = "0.1.0"

// BuildInformation describes the build of the library. Its JSON keys are those of the build information of every
// flightbox implementation (implementation, version, backend, document_formats, test_support), followed by
// Go-specific ones; the build-info subcommand of the test driver prints them.
type BuildInformation struct {
	// Implementation is "go".
	Implementation string `json:"implementation"`
	// Version is [Version].
	Version string `json:"version"`
	// Backend is the crypto backend, "GO_CRYPTO": the standard library, golang.org/x/crypto and filippo.io/bigmod.
	Backend string `json:"backend"`
	// DocumentFormats are the names of the document formats of the build, "json" and "cbor": a Go build always has
	// both.
	DocumentFormats []string `json:"document_formats"`
	// TestSupport tells whether the library holds test-only entry points (deterministic randomness, for instance):
	// always false, the test support of the Go tree being internal to its tests and test driver.
	TestSupport bool `json:"test_support"`
	// FIPS140Enabled is crypto/fips140.Enabled(): whether the Go Cryptographic Module runs in FIPS 140-3 mode.
	FIPS140Enabled bool `json:"fips140_enabled"`
	// FIPS140Version is crypto/fips140.Version(), the version of the Go Cryptographic Module.
	FIPS140Version string `json:"fips140_version"`
	// GoVersion is runtime.Version(), the Go toolchain that built the program.
	GoVersion string `json:"go_version"`
}

// GetBuildInformation returns the build information of the library.
func GetBuildInformation() BuildInformation {
	return BuildInformation{
		Implementation:  "go",
		Version:         Version,
		Backend:         "GO_CRYPTO",
		DocumentFormats: slices.Clone(hosttools.DocumentFormatNames),
		TestSupport:     false,
		FIPS140Enabled:  fips140.Enabled(),
		FIPS140Version:  fips140.Version(),
		GoVersion:       runtime.Version(),
	}
}
