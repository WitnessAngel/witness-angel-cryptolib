// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package testsupport

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The first outputs of the C driver's generator. For seeds 0 and 1, bytes 6 to 15 of the cryptainer_uid made by
// the C and Rust drivers' encrypt-cryptainer (default time) are the first 10 bytes drawn: afcd1d7b39a820e2f465
// and c15c0289ec2d0a9167ec, with the time prefix 1012a48a9000 of 2026-01-01.
func TestSplitMix64OutputsEqualTheCDriverOnes(t *testing.T) {
	expected := map[uint64][]uint64{
		0: {0xe220a8397b1dcdaf, 0x6e789e6aa1b965f4, 0x06c45d188009454f},
		1: {0x910a2dec89025cc1, 0xbeeb8da1658eec67, 0xf893a2eefb32555e},
	}
	for seed, outputs := range expected {
		state := seed
		for index, output := range outputs {
			if got := SplitMix64Next(&state); got != output {
				t.Errorf("seed %d output %d: %#x, expected %#x", seed, index, got, output)
			}
		}
	}
	cryptainerUIDRandomParts := map[uint64]string{0: "afcd1d7b39a820e2f465", 1: "c15c0289ec2d0a9167ec"}
	for seed, expectedHex := range cryptainerUIDRandomParts {
		hooks := NewDeterministicHooks(seed, DefaultTime)
		random := make([]byte, 10)
		if err := hooks.FillRandom(random); err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(random) != expectedHex {
			t.Errorf("seed %d: %x, expected %s", seed, random, expectedHex)
		}
		if value, ok := hooks.UnixTimeInTenThousandthsOfSecond(); !ok || value != 0x1012a48a9000 {
			t.Errorf("clock %#x %v", value, ok)
		}
		if value, _ := hooks.UnixTimeInTenThousandthsOfSecond(); value != DefaultTime+1 {
			t.Errorf("clock not incremented: %d", value)
		}
	}
}

func TestDeterministicHooksDropTheRestOfTheLastOutput(t *testing.T) {
	first := NewDeterministicHooks(1, DefaultTime)
	threeBytes := make([]byte, 3)
	eightBytes := make([]byte, 8)
	_ = first.FillRandom(threeBytes)
	_ = first.FillRandom(eightBytes)
	second := NewDeterministicHooks(1, DefaultTime)
	sixteenBytes := make([]byte, 16)
	_ = second.FillRandom(sixteenBytes)
	if !bytes.Equal(threeBytes, sixteenBytes[:3]) || !bytes.Equal(eightBytes, sixteenBytes[8:]) {
		t.Errorf("%x %x %x", threeBytes, eightBytes, sixteenBytes)
	}
}

func TestDeterministicHooksFailureIsCounted(t *testing.T) {
	hooks := NewDeterministicHooks(1, DefaultTime)
	hooks.FailAtCallIndex = 1
	buffer := make([]byte, 4)
	if hooks.FillRandom(buffer) != nil || hooks.FillRandom(buffer) == nil || hooks.FillRandom(buffer) != nil {
		t.Fatal("unexpected failure pattern")
	}
	if hooks.CallCount != 3 || !hooks.FailureWasInjected || hooks.ProducedByteCount != 8 {
		t.Errorf("%+v", hooks)
	}
}

func TestReplayedRandomHooks(t *testing.T) {
	hooks := NewReplayedRandomHooks([]byte{1, 2, 3, 4, 5})
	buffer := make([]byte, 3)
	if hooks.FillRandom(buffer) != nil || !bytes.Equal(buffer, []byte{1, 2, 3}) {
		t.Fatal(buffer)
	}
	if hooks.FillRandom(buffer) == nil || hooks.Offset != 3 {
		t.Fatal("exhaustion not reported, or offset advanced")
	}
	if hooks.FillRandom(buffer[:2]) != nil || hooks.Offset != 5 || hooks.CallCount != 3 {
		t.Fatalf("%+v", hooks)
	}
}

// Every vector file loads, and its structure is fully covered by the loaders' types.
func TestEveryVectorFileLoads(t *testing.T) {
	directory, err := TestVectorsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]any{
		"backend_conformance_vectors.json":  &BackendConformanceVectors{},
		"primitive_vectors.json":            &PrimitiveVectors{},
		"wacbor_specification_vectors.json": &[]WACBORSpecificationVector{},
		"writer_expected_outputs.json":      &[]WriterExpectedOutput{},
		"device_profile_samples.json":       &[]DeviceProfileSample{},
	}
	for name, target := range targets {
		content, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(content))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(target); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	wacbor, err := LoadWACBORSpecificationVectors()
	if err != nil || len(wacbor) != 62 {
		t.Errorf("WA-CBOR vectors: %d %v", len(wacbor), err)
	}
	writers, err := LoadWriterExpectedOutputs()
	if err != nil || len(writers) != 7 {
		t.Errorf("writer outputs: %d %v", len(writers), err)
	}
	samples, err := LoadDeviceProfileSamples()
	if err != nil || len(samples) != 146 {
		t.Errorf("profile samples: %d %v", len(samples), err)
	}
	backend, err := LoadBackendConformanceVectors()
	if err != nil || len(backend.RawRSA) != 2 || len(backend.MLKEM768.PublicKey) != 1184 {
		t.Errorf("backend vectors: %v", err)
	}
	primitives, err := LoadPrimitiveVectors()
	if err != nil || len(primitives.EAX) != 10 || len(primitives.SymmetricCipherdicts) != 15 ||
		len(primitives.Shamir.Shards) != primitives.Shamir.ShardCount {
		t.Errorf("primitive vectors: %v", err)
	}
}
