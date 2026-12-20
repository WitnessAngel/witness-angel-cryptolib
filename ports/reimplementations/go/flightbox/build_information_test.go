// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The version and the build information (capability flightbox-encryptor-api, requirement "Version and build
// information").

import (
	"crypto/fips140"
	"encoding/json"
	"os"
	"regexp"
	"runtime"
	"slices"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
)

func TestVersionIsTheOneOfTheReadme(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	statements := regexp.MustCompile("(?m)^Library version: `([^`]+)`").FindAllSubmatch(readme, -1)
	if len(statements) != 1 {
		t.Fatalf("%d version statement(s) in the README", len(statements))
	}
	if string(statements[0][1]) != flightbox.Version {
		t.Fatalf("README version %s, flightbox.Version %s", statements[0][1], flightbox.Version)
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(flightbox.Version) {
		t.Fatalf("version %q", flightbox.Version)
	}
}

func TestBuildInformation(t *testing.T) {
	information := flightbox.GetBuildInformation()
	if information.Implementation != "go" || information.Version != flightbox.Version ||
		information.Backend != "GO_CRYPTO" || !slices.Equal(information.DocumentFormats, []string{"json", "cbor"}) ||
		information.TestSupport || information.FIPS140Enabled != fips140.Enabled() ||
		information.FIPS140Version != fips140.Version() || information.GoVersion != runtime.Version() {
		t.Fatalf("%+v", information)
	}
	// Each call returns its own slice
	information.DocumentFormats[0] = "xml"
	if flightbox.GetBuildInformation().DocumentFormats[0] != "json" {
		t.Fatal("shared document formats")
	}

	// The JSON keys common to every implementation, then the Go ones
	document, err := json.Marshal(flightbox.GetBuildInformation())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(document, &fields); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for key := range fields {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"backend", "document_formats", "fips140_enabled", "fips140_version", "go_version",
		"implementation", "test_support", "version"}) {
		t.Fatalf("keys %v", keys)
	}
	if fields["implementation"] != "go" || fields["version"] != flightbox.Version || fields["test_support"] != false {
		t.Fatalf("%s", document)
	}
}
