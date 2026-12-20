// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Robustness (design D13, D11): white-box wiping checks after finalization and after aborted creations, no secret of
// a deterministic run in any error message, allocations independent of the payload size, and parallel encryptors
// on one profile (run under go test -race by the build script).

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// trackedSecrets records the secrets created by the core during a test (not parallel).
type trackedSecrets struct {
	symkeys []*primitives.Symkey
	shards  []*primitives.ShamirShards
	buffers []*encoding.SecretBuffer
}

func trackSecrets(t *testing.T) *trackedSecrets {
	tracked := &trackedSecrets{}
	trackSecret = func(secret any) {
		switch typed := secret.(type) {
		case *primitives.Symkey:
			tracked.symkeys = append(tracked.symkeys, typed)
		case *primitives.ShamirShards:
			tracked.shards = append(tracked.shards, typed)
		case *encoding.SecretBuffer:
			tracked.buffers = append(tracked.buffers, typed)
		default:
			t.Errorf("unexpected tracked secret %T", secret)
		}
	}
	t.Cleanup(func() { trackSecret = func(any) {} })
	return tracked
}

func isZero(data []byte) bool {
	return bytes.Equal(data, make([]byte, len(data)))
}

// checkAllWiped checks that every tracked secret is cleared, and returns their count.
func (tracked *trackedSecrets) checkAllWiped(t *testing.T, context string) int {
	t.Helper()
	for index, symkey := range tracked.symkeys {
		if !isZero(symkey.Key[:]) || !isZero(symkey.IVOrNonce()) {
			t.Fatalf("%s: symkey %d not wiped", context, index)
		}
	}
	for index, shards := range tracked.shards {
		for shardIndex := range shards.Count() {
			if !isZero(shards.Shard(shardIndex)) {
				t.Fatalf("%s: shards %d not wiped", context, index)
			}
		}
	}
	for index, buffer := range tracked.buffers {
		content := buffer.Bytes()
		if buffer.Len() != 0 || !isZero(content[:cap(content)]) {
			t.Fatalf("%s: secret buffer %d not wiped", context, index)
		}
	}
	return len(tracked.symkeys) + len(tracked.shards) + len(tracked.buffers)
}

// recordedSecrets returns the random outputs of at least 16 bytes of hooks (symkeys, IVs and nonces, OAEP seeds,
// X25519 scalars, ML-KEM coins, Shamir coefficients).
func recordedSecrets(outputs [][]byte) [][]byte {
	var secrets [][]byte
	for _, output := range outputs {
		if len(output) >= 16 {
			secrets = append(secrets, output)
		}
	}
	return secrets
}

// checkNoSecretIn fails if a recorded secret, raw, in hex or in base64, appears in data.
func checkNoSecretIn(t *testing.T, secrets [][]byte, data []byte, what string) {
	t.Helper()
	for _, secret := range secrets {
		for _, rendering := range [][]byte{secret, []byte(hex.EncodeToString(secret)),
			[]byte(strings.ToUpper(hex.EncodeToString(secret))), []byte(base64.StdEncoding.EncodeToString(secret)),
			[]byte(base64.RawStdEncoding.EncodeToString(secret))} {
			// The first 16 bytes or characters of each rendering suffice to find a copy
			if bytes.Contains(data, rendering[:16]) {
				t.Fatalf("a secret of the run is in %s", what)
			}
		}
	}
}

// The scenario "Owned buffers wiped": after finalization and after aborted creations.
func TestSecretsAreWipedAfterFinalizationAndAbortedCreations(t *testing.T) {
	for _, format := range bothFormats {
		for _, sampleName := range []string{"nested_all_layer_kinds", "minimal_rsa_authenticator",
			"corpus_2026_cbor_key_ciphertexts_05"} {
			profile := loadSample(t, sampleName)
			context := fmt.Sprintf("%s in %v", sampleName, format)

			tracked := trackSecrets(t)
			hooks := newHooks(88)
			hooks.RecordOutputs = true
			var sink bytes.Buffer
			encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: format, Metadata: sampleMetadata(),
				Hooks: hooks, PayloadSink: &sink, PayloadProcessingSliceSize: 64})
			if err != nil {
				t.Fatal(err)
			}
			payload := buildPayload(1000)
			if _, err := encryptor.ReadFrom(bytes.NewReader(payload)); err != nil {
				t.Fatal(err)
			}
			pipeline := encryptor.pipeline
			finished, err := encryptor.FinalizeCryptainer()
			if err != nil {
				t.Fatal(err)
			}
			if tracked.checkAllWiped(t, context) < 3 {
				t.Fatalf("%s: too few tracked secrets", context)
			}
			// What the encryptor still references: its scratch and read blocks, wiped, and what it wrote
			if !isZero(pipeline.firstScratchBlock) || !isZero(pipeline.secondScratchBlock) ||
				!isZero(encryptor.readBlock) {
				t.Fatalf("%s: scratch blocks not wiped", context)
			}
			if encryptor.cryptainer != nil {
				t.Fatalf("%s: the encryptor still references the cryptainer", context)
			}
			var cryptainerBytes bytes.Buffer
			if _, err := finished.WriteTo(&cryptainerBytes); err != nil {
				t.Fatal(err)
			}
			secrets := recordedSecrets(hooks.RecordedOutputs)
			checkNoSecretIn(t, secrets, cryptainerBytes.Bytes(), "the cryptainer")
			checkNoSecretIn(t, secrets, sink.Bytes(), "the payload ciphertext")
			checkNoSecretIn(t, secrets, pipeline.firstScratchBlock, "a scratch block")

			// A random failure at each call, then a payload writer failure: everything created was wiped
			for failingCallIndex := range hooks.CallCount {
				tracked := trackSecrets(t)
				failingHooks := newHooks(88)
				failingHooks.FailAtCallIndex = failingCallIndex
				failingHooks.RecordOutputs = true
				_, err := NewEncryptor(profile, EncryptorOptions{Format: format, Metadata: sampleMetadata(),
					Hooks: failingHooks})
				assertKind(t, err, common.ErrRandomnessFailure, context)
				tracked.checkAllWiped(t, fmt.Sprintf("%s, failure of draw %d", context, failingCallIndex))
				checkNoSecretIn(t, recordedSecrets(failingHooks.RecordedOutputs), []byte(err.Error()),
					"an error message")
			}
			tracked = trackSecrets(t)
			hooks = newHooks(88)
			hooks.RecordOutputs = true
			encryptor, err = NewEncryptor(profile, EncryptorOptions{Format: format, Hooks: hooks,
				PayloadSink: &limitedWriter{capacity: 100, err: errSinkBroken}, PayloadProcessingSliceSize: 16})
			if err != nil {
				t.Fatal(err)
			}
			_, err = encryptor.Write(payload)
			assertKind(t, err, common.ErrSinkWriteFailure, context)
			tracked.checkAllWiped(t, context+", writer failure")
			if !isZero(encryptor.pipeline.firstScratchBlock) || !isZero(encryptor.pipeline.secondScratchBlock) {
				t.Fatalf("%s: scratch blocks not wiped after a failure", context)
			}
			checkNoSecretIn(t, recordedSecrets(hooks.RecordedOutputs), []byte(err.Error()), "an error message")
		}
	}
}

// The scenario "Secrets absent from errors": the error paths of the key wrapping under deterministic randomness.
func TestSecretsAreAbsentFromErrorMessages(t *testing.T) {
	hooks := newHooks(89)
	hooks.RecordOutputs = true
	symkey, err := primitives.GenerateSymkey(hooks, primitives.AESEAX)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes := symkey.Serialize(common.FormatCBOR).Bytes()
	var messages []string
	collect := func(err error) {
		if err == nil {
			t.Fatal("no error")
		}
		messages = append(messages, err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err))
	}
	// Invalid keys of each algorithm, a failing hook at each draw, invalid metadata
	for _, publicKey := range []*primitives.AsymmetricPublicKey{
		{Algo: primitives.ECIESX25519, KeyBytes: make([]byte, 32)},
		{Algo: primitives.ECIESX25519, KeyBytes: make([]byte, 31)},
		{Algo: primitives.MLKEM768Cipher, KeyBytes: bytes.Repeat([]byte{0xff}, 1184)},
		{Algo: primitives.MLKEM768Cipher, KeyBytes: make([]byte, 10)},
	} {
		_, err := primitives.AsymmetricWrapKeyStruct(hooks, publicKey, common.FormatCBOR, keyBytes, nil)
		collect(err)
	}
	profile := loadSample(t, "nested_all_layer_kinds")
	reference := newHooks(90)
	if _, err := NewEncryptor(profile, EncryptorOptions{Hooks: reference}); err != nil {
		t.Fatal(err)
	}
	for failingCallIndex := range reference.CallCount {
		failingHooks := newHooks(90)
		failingHooks.FailAtCallIndex = failingCallIndex
		failingHooks.RecordOutputs = true
		_, err := NewEncryptor(profile, EncryptorOptions{Hooks: failingHooks})
		collect(err)
		hooks.RecordedOutputs = append(hooks.RecordedOutputs, failingHooks.RecordedOutputs...)
	}
	_, err = primitives.SerializeKeyStruct(common.FormatCBOR, keyBytes, encoding.NewText("not a map"))
	collect(err)
	secrets := append(recordedSecrets(hooks.RecordedOutputs), keyBytes)
	for _, message := range messages {
		checkNoSecretIn(t, secrets, []byte(message), "an error message")
	}
	// Formatting an encryptor or a profile shows no secret either
	encryptorHooks := newHooks(91)
	encryptorHooks.RecordOutputs = true
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: encryptorHooks})
	if err != nil {
		t.Fatal(err)
	}
	formatted := fmt.Sprintf("%v %+v %v %+v", encryptor, encryptor, profile, profile)
	checkNoSecretIn(t, recordedSecrets(encryptorHooks.RecordedOutputs), []byte(formatted), "a formatted encryptor")
}

// The scenario "Large offloaded payload in bounded memory": the memory allocated from creation to finalization does
// not depend on the payload size nor on the write sizes.
func TestAllocationsDoNotDependOnThePayloadSize(t *testing.T) {
	const largePayloadSize = 64 << 20
	largePayload := buildPayload(largePayloadSize)
	smallPayload := largePayload[:4096]
	for _, sampleName := range []string{"minimal_rsa_authenticator", "nested_all_layer_kinds"} {
		profile := loadSample(t, sampleName)
		measure := func(payload []byte, writeLength int) (uint64, uint64) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(92), PayloadSink: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			for start := 0; start < len(payload); start += writeLength {
				if _, err := encryptor.Write(payload[start:min(start+writeLength, len(payload))]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := encryptor.FinalizeCryptainer(); err != nil {
				t.Fatal(err)
			}
			runtime.ReadMemStats(&after)
			return after.TotalAlloc - before.TotalAlloc, after.Mallocs - before.Mallocs
		}
		smallBytes, smallCount := measure(smallPayload, 4096)
		for _, writeLength := range []int{4096, largePayloadSize} {
			largeBytes, largeCount := measure(largePayload, writeLength)
			// A fixed margin, against runtime noise: 16 KiB and 64 allocations
			if largeBytes > smallBytes+16<<10 || largeCount > smallCount+64 {
				t.Fatalf("%s, writes of %d: %d bytes in %d allocations for 64 MiB, against %d in %d for 4 KiB",
					sampleName, writeLength, largeBytes, largeCount, smallBytes, smallCount)
			}
		}
	}
}

// The scenario "Parallel encryptors on one profile": 16 goroutines share one profile.
func TestParallelEncryptorsOnOneProfile(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	results := make([][]byte, 16)
	var group sync.WaitGroup
	for index := range results {
		group.Go(func() {
			var sink, cryptainer bytes.Buffer
			encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: bothFormats[index%2],
				Metadata: sampleMetadata(), PayloadSink: &sink})
			if err != nil {
				t.Error(err)
				return
			}
			defer encryptor.Close()
			if _, err := encryptor.Write(buildPayload(5000 + index)); err != nil {
				t.Error(err)
				return
			}
			finished, err := encryptor.FinalizeCryptainer()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := finished.WriteTo(&cryptainer); err != nil {
				t.Error(err)
				return
			}
			results[index] = cryptainer.Bytes()
		})
	}
	group.Wait()
	for index, result := range results {
		tree := readDocument(t, bothFormats[index%2], result)
		if textAt(t, tree, "cryptainer_state") != "FINISHED" {
			t.Fatalf("cryptainer %d", index)
		}
		for other := range index {
			if bytes.Equal(result, results[other]) {
				t.Fatalf("cryptainers %d and %d are equal", index, other)
			}
		}
	}
}

func TestSecretErasureVariant(t *testing.T) {
	// With GOEXPERIMENT=runtimesecret the build script runs this whole package with secret.Do
	t.Logf("runtime/secret erasure enabled: %v", secretErasureEnabled)
	ran := false
	runWithSecretErasure(func() { ran = true })
	if !ran {
		t.Fatal("runWithSecretErasure did not run its function")
	}
}
