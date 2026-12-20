// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Lifecycle of the encryptor (design D11): options and metadata checked before any draw, the FIPS 140-only refusal,
// the wrong and failed states, writer and hook failures, metadata copies, empty payloads and empty writes.

import (
	"bytes"
	"crypto/fips140"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func TestOptionsAreCheckedBeforeAnyRandomDraw(t *testing.T) {
	profile := loadSample(t, "minimal_rsa_authenticator")
	hooks := newHooks(76)
	if DefaultPayloadProcessingSliceSize != 4096 {
		t.Fatal(DefaultPayloadProcessingSliceSize)
	}
	for _, options := range []EncryptorOptions{
		{PayloadProcessingSliceSize: 1}, {PayloadProcessingSliceSize: 15}, {PayloadProcessingSliceSize: 17},
		{PayloadProcessingSliceSize: 4095}, {PayloadProcessingSliceSize: 4097}, {PayloadProcessingSliceSize: -16},
		{PayloadProcessingSliceSize: maximumPayloadProcessingSliceSize + 16}, {Format: 2}, {Format: -1},
		{MaxInlineCiphertextSize: -1},
	} {
		options.Hooks = hooks
		_, err := NewEncryptor(profile, options)
		assertKind(t, err, common.ErrInvalidArgument, "invalid options")
		options.PayloadSink = io.Discard
		_, err = NewEncryptor(profile, options)
		assertKind(t, err, common.ErrInvalidArgument, "invalid options, offloaded")
	}
	_, err := NewEncryptor(nil, EncryptorOptions{Hooks: hooks})
	assertKind(t, err, common.ErrInvalidArgument, "no profile")
	if hooks.CallCount != 0 || hooks.ClockCallCount != 0 {
		t.Fatal("hooks called")
	}
	// The zero options: inline Extended JSON
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: hooks})
	if err != nil {
		t.Fatal(err)
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil || finished.DocumentFormat() != common.FormatExtendedJSON ||
		textAt(t, finished.Tree(), "payload_ciphertext_struct.ciphertext_location") != "inline" {
		t.Fatalf("zero options: %v", err)
	}
}

// nestedMetadata returns {"a": {"a": ... {}}} of levelCount levels.
func nestedMetadata(levelCount int) map[string]any {
	metadata := map[string]any{}
	for level := 1; level < levelCount; level++ {
		metadata = map[string]any{"a": metadata}
	}
	return metadata
}

func TestMetadataAreCheckedBeforeAnyRandomDraw(t *testing.T) {
	profile := loadSample(t, "minimal_rsa_authenticator")
	hooks := newHooks(78)
	refused := func(metadata any) error {
		t.Helper()
		_, err := NewEncryptor(profile, EncryptorOptions{Metadata: metadata, Hooks: hooks})
		if err == nil {
			t.Fatalf("metadata %v accepted", metadata)
		}
		return err
	}
	// Not a map
	assertKind(t, refused("x"), common.ErrInvalidProfile, "text metadata")
	assertKind(t, refused([]any{}), common.ErrInvalidProfile, "array metadata")
	assertKind(t, refused(map[string]string{}), common.ErrInvalidProfile, "map[string]string metadata")
	// An Extended JSON keyword map, at any depth (the scenario "Extended JSON keyword map rejected")
	keywordMap := map[string]any{"$uuid": "0123"}
	assertKind(t, refused(keywordMap), common.ErrInvalidProfile, "keyword map")
	assertKind(t, refused(map[string]any{"inner": keywordMap}), common.ErrInvalidProfile, "nested keyword map")
	err := refused(map[string]any{"items": []any{int64(1), keywordMap}})
	assertKind(t, err, common.ErrInvalidProfile, "keyword map in an array")
	if common.LocationOf(err) != "items[1]" {
		t.Errorf("location %q", common.LocationOf(err))
	}
	// The scenario "Float metadata rejected"
	err = refused(map[string]any{"k": 1.0})
	assertKind(t, err, common.ErrUnsupportedType, "float metadata")
	if common.LocationOf(err) != "k" {
		t.Errorf("location %q", common.LocationOf(err))
	}
	// A self-containing map
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	assertKind(t, refused(cyclic), common.ErrNestingTooDeep, "cyclic metadata")
	// Depth: 63 levels pass, 64 do not (metadata sit at depth 2 of cryptainers and key structs)
	assertKind(t, refused(nestedMetadata(64)), common.ErrNestingTooDeep, "64 levels")
	if hooks.CallCount != 0 || hooks.ClockCallCount != 0 {
		t.Fatal("hooks called before the metadata checks")
	}

	for _, format := range bothFormats {
		metadata := nestedMetadata(63)
		result := mustEncryptPayload(t, newHooks(78), profile, encryptionSettings{format: format, metadata: metadata},
			[]byte("abc"))
		expected, _ := encoding.ConvertNativeMetadata(metadata, 63)
		if !mustPath(t, result.cryptainer, "cryptainer_metadata").Equal(expected) {
			t.Fatal("63 levels of metadata")
		}
		// A lower configured depth applies to metadata too
		limits, _ := common.NewEncryptorLimits(8, 16, 4096)
		shallowProfile, err := LoadDeviceProfile(sampleCBOR(t, "minimal_rsa_authenticator"), limits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewEncryptor(shallowProfile, EncryptorOptions{Format: format, Metadata: nestedMetadata(15),
			Hooks: newHooks(78)}); err != nil {
			t.Fatal(err)
		}
		_, err = NewEncryptor(shallowProfile, EncryptorOptions{Format: format, Metadata: nestedMetadata(16),
			Hooks: newHooks(78)})
		assertKind(t, err, common.ErrNestingTooDeep, "16 levels with a limit of 16")
	}

	// The scenario "Non-ASCII and non-BMP metadata": escaped, keys in code point order (U+E000 before U+1F600,
	// unlike the UTF-16 order)
	label := "Caf\u00e9 \u2615"
	metadata := map[string]any{"label": label, "\U0001F600": int64(1), "\uE000": int64(2)}
	result := mustEncryptPayload(t, newHooks(78), profile, encryptionSettings{metadata: metadata}, []byte("abc"))
	text := string(result.cryptainerBytes)
	expected := strings.ReplaceAll(`"cryptainer_metadata": {"label": "Caf#u00e9 #u2615", "#ue000": 2, "#ud83d#ude00": 1}`, "#", `\`)
	if !strings.Contains(text, expected) {
		t.Fatalf("no %s in %s", expected, text)
	}
	for index := range len(text) {
		if text[index] >= 0x80 {
			t.Fatal("a non-ASCII byte in Extended JSON")
		}
	}
	if textAt(t, result.cryptainer, "cryptainer_metadata.label") != label {
		t.Fatal("metadata read back")
	}
}

// The scenario "Caller mutation after creation", and the copy of []byte values.
func TestMetadataAreCopiedAtCreation(t *testing.T) {
	profile := loadSample(t, "minimal_rsa_authenticator")
	blob := []byte{1, 2, 3}
	metadata := sampleMetadata()
	metadata["blob"] = blob
	metadata["list"] = []any{"x"}
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Metadata: metadata, Hooks: newHooks(79)})
	if err != nil {
		t.Fatal(err)
	}
	metadata["device_id"] = "changed"
	metadata["extra"] = true
	metadata["list"].([]any)[0] = "y"
	blob[0] = 9
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	expected := sampleMetadata()
	expected["blob"] = []byte{1, 2, 3}
	expected["list"] = []any{"x"}
	expectedValue, _ := encoding.ConvertNativeMetadata(expected, 63)
	if !finished.Tree().Get("cryptainer_metadata").Equal(expectedValue) {
		t.Fatal("the metadata changed after creation")
	}
}

// limitedWriter accepts a given number of bytes, then fails with err.
type limitedWriter struct {
	bytes                 []byte
	capacity              int
	err                   error
	writeCountAfterFailed int
	hasFailed             bool
}

func (writer *limitedWriter) Write(p []byte) (int, error) {
	if writer.hasFailed {
		writer.writeCountAfterFailed++
	}
	if len(writer.bytes)+len(p) > writer.capacity {
		writer.hasFailed = true
		return 0, writer.err
	}
	writer.bytes = append(writer.bytes, p...)
	return len(p), nil
}

// shortWriter accepts one byte less than asked, without error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return max(len(p)-1, 0), nil }

var errSinkBroken = errors.New("sink broken")

// The scenario "Failed encryptor": the writer error is wrapped, then every call gives the wrong-state error.
func TestAnEncryptorIsUnusableAfterAFailedCall(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	payload := buildPayload(200)

	// The payload writer fails in the middle of a write
	sink := &limitedWriter{capacity: 100, err: errSinkBroken}
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(80), PayloadSink: sink,
		PayloadProcessingSliceSize: 16})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Write(payload[:64]); err != nil {
		t.Fatal(err)
	}
	written, err := encryptor.Write(payload[64:])
	assertKind(t, err, common.ErrSinkWriteFailure, "failing writer")
	if !errors.Is(err, errSinkBroken) || written != 0 {
		t.Fatalf("the writer error is not wrapped: %v", err)
	}
	// Every later call is refused, without touching the writer
	_, err = encryptor.Write([]byte("more"))
	assertKind(t, err, common.ErrWrongState, "write after failure")
	_, err = encryptor.Write(nil)
	assertKind(t, err, common.ErrWrongState, "empty write after failure")
	_, err = encryptor.ReadFrom(bytes.NewReader([]byte("more")))
	assertKind(t, err, common.ErrWrongState, "ReadFrom after failure")
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrWrongState, "FinalizeCryptainer after failure")
	if sink.writeCountAfterFailed != 0 || len(sink.bytes) != 96 {
		t.Fatalf("%d writes after the failure, %d bytes", sink.writeCountAfterFailed, len(sink.bytes))
	}
	if encryptor.Close() != nil || encryptor.Close() != nil {
		t.Fatal("Close")
	}

	// The payload writer fails at finalization (the last bytes do not fit)
	cbcProfile := loadSample(t, "minimal_rsa_authenticator")
	encryptor, err = NewEncryptor(cbcProfile, EncryptorOptions{Hooks: newHooks(80),
		PayloadSink: &limitedWriter{capacity: 16, err: errSinkBroken}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Write(payload[:17]); err != nil {
		t.Fatal(err)
	}
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrSinkWriteFailure, "failing writer at finalization")
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrWrongState, "FinalizeCryptainer after failure")

	// A short write without error is a failure too
	encryptor, _ = NewEncryptor(cbcProfile, EncryptorOptions{Hooks: newHooks(80), PayloadSink: shortWriter{}})
	_, err = encryptor.Write(payload[:17])
	assertKind(t, err, common.ErrSinkWriteFailure, "short write")
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}

	// An inline ciphertext beyond its maximum size
	encryptor, err = NewEncryptor(cbcProfile, EncryptorOptions{Hooks: newHooks(80), MaxInlineCiphertextSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Write(payload[:63]); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatalf("64 bytes of inline ciphertext: %v", err)
	}
	encryptor, _ = NewEncryptor(cbcProfile, EncryptorOptions{Hooks: newHooks(80), MaxInlineCiphertextSize: 64})
	_, _ = encryptor.Write(payload[:64])
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrOutOfMemory, "80 bytes of inline ciphertext")

	// The cryptainer writer fails: the finished cryptainer stays writable elsewhere
	encryptor, _ = NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(80)})
	_, _ = encryptor.Write(payload)
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		t.Fatal(err)
	}
	failingWriter := &limitedWriter{capacity: 300, err: errSinkBroken}
	writtenLength, err := finished.WriteTo(failingWriter)
	assertKind(t, err, common.ErrSinkWriteFailure, "failing cryptainer writer")
	if !errors.Is(err, errSinkBroken) || writtenLength != int64(len(failingWriter.bytes)) {
		t.Fatalf("WriteTo: %d, %v", writtenLength, err)
	}
	var firstCopy, secondCopy bytes.Buffer
	_, _ = finished.WriteTo(&firstCopy)
	_, _ = finished.WriteTo(&secondCopy)
	if !bytes.Equal(firstCopy.Bytes(), secondCopy.Bytes()) || firstCopy.Len() <= 300 ||
		!bytes.HasPrefix(firstCopy.Bytes(), failingWriter.bytes) {
		t.Fatal("rewriting the finished cryptainer")
	}

	// A reader error fails the encryptor, and is returned as is
	encryptor, _ = NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(80)})
	readLength, err := encryptor.ReadFrom(io.MultiReader(bytes.NewReader(payload[:10]), failingReader{}))
	if !errors.Is(err, errReaderBroken) || readLength != 10 {
		t.Fatalf("ReadFrom: %d, %v", readLength, err)
	}
	_, err = encryptor.Write(payload)
	assertKind(t, err, common.ErrWrongState, "write after a reader error")
}

var errReaderBroken = errors.New("reader broken")

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errReaderBroken }

// The scenario "Write after finalization", and Close.
func TestWrongStateAfterFinalizationAndClose(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	var sink bytes.Buffer
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(85), PayloadSink: &sink})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		t.Fatal(err)
	}
	writtenLength := sink.Len()
	_, err = encryptor.Write([]byte("too late"))
	assertKind(t, err, common.ErrWrongState, "write after finalization")
	_, err = encryptor.ReadFrom(bytes.NewReader([]byte("too late")))
	assertKind(t, err, common.ErrWrongState, "ReadFrom after finalization")
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrWrongState, "second finalization")
	if sink.Len() != writtenLength {
		t.Fatal("written after finalization")
	}
	if encryptor.Close() != nil || encryptor.Close() != nil {
		t.Fatal("Close after finalization")
	}

	encryptor, _ = NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(85), PayloadSink: &sink})
	if _, err := encryptor.Write(buildPayload(100)); err != nil {
		t.Fatal(err)
	}
	if encryptor.Close() != nil {
		t.Fatal("Close")
	}
	_, err = encryptor.Write([]byte("after close"))
	assertKind(t, err, common.ErrWrongState, "write after Close")
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrWrongState, "FinalizeCryptainer after Close")
	if !bytes.Equal(encryptor.pipeline.firstScratchBlock, make([]byte, len(encryptor.pipeline.firstScratchBlock))) {
		t.Fatal("scratch block not wiped by Close")
	}
}

// A late Write or FinalizeCryptainer on a finished encryptor leaves its cryptainer complete and writable, as the C
// library does since its pending fixes (C-4, design.md), in both formats and both ciphertext locations.
func TestAFinishedCryptainerStaysWritableAfterLateCalls(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	for _, format := range bothFormats {
		for _, isOffloaded := range []bool{false, true} {
			var payloadSink bytes.Buffer
			options := EncryptorOptions{Format: format, Hooks: newHooks(86)}
			if isOffloaded {
				options.PayloadSink = &payloadSink
			}
			encryptor, err := NewEncryptor(profile, options)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := encryptor.Write(buildPayload(1000)); err != nil {
				t.Fatal(err)
			}
			finished, err := encryptor.FinalizeCryptainer()
			if err != nil {
				t.Fatal(err)
			}
			var before bytes.Buffer
			if _, err := finished.WriteTo(&before); err != nil {
				t.Fatal(err)
			}
			_, err = encryptor.Write([]byte("too late"))
			assertKind(t, err, common.ErrWrongState, "write after finalization")
			_, err = encryptor.FinalizeCryptainer()
			assertKind(t, err, common.ErrWrongState, "second finalization")
			var after bytes.Buffer
			if _, err := finished.WriteTo(&after); err != nil {
				t.Fatalf("written after late calls: %v", err)
			}
			if !bytes.Equal(before.Bytes(), after.Bytes()) || before.Len() == 0 {
				t.Fatal("the finished cryptainer changed after late calls")
			}
			if encryptor.Close() != nil {
				t.Fatal("Close")
			}
			after.Reset()
			if _, err := finished.WriteTo(&after); err != nil || !bytes.Equal(before.Bytes(), after.Bytes()) {
				t.Fatalf("written after Close: %v", err)
			}
		}
	}
}

// The scenario "Random hook failure": a failure at each call of the random hook aborts the creation with the
// randomness error, and nothing was written anywhere.
func TestARandomHookFailureAtAnyCallAbortsTheCreation(t *testing.T) {
	for _, format := range bothFormats {
		for _, sampleName := range []string{"nested_all_layer_kinds", "minimal_rsa_authenticator",
			"corpus_2026_cbor_key_ciphertexts_04"} {
			profile := loadSample(t, sampleName)
			hooks := newHooks(81)
			var sink bytes.Buffer
			if _, err := NewEncryptor(profile, EncryptorOptions{Format: format, Metadata: sampleMetadata(),
				Hooks: hooks, PayloadSink: &sink}); err != nil {
				t.Fatal(err)
			}
			callCount := hooks.CallCount
			if callCount < 4 {
				t.Fatalf("%s: %d draws", sampleName, callCount)
			}
			for failingCallIndex := range callCount {
				hooks := newHooks(81)
				hooks.FailAtCallIndex = failingCallIndex
				var sink bytes.Buffer
				encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: format, Metadata: sampleMetadata(),
					Hooks: hooks, PayloadSink: &sink})
				if encryptor != nil {
					t.Fatalf("%s: creation despite a failure of call %d", sampleName, failingCallIndex)
				}
				assertKind(t, err, common.ErrRandomnessFailure, "random failure")
				if !errors.Is(err, testsupport.ErrInjectedRandomFailure) {
					t.Fatalf("the hook error is not wrapped: %v", err)
				}
				if hooks.CallCount != failingCallIndex+1 || sink.Len() != 0 {
					t.Fatalf("%s: draws after the failure, or bytes written", sampleName)
				}
			}
			// All the randomness is drawn at creation: steps 2 and 3 draw nothing
			hooks = newHooks(81)
			mustEncryptPayload(t, hooks, profile, encryptionSettings{format: format, metadata: sampleMetadata(),
				chunkLength: 9}, bytes.Repeat([]byte{1}, 100))
			if hooks.CallCount != callCount {
				t.Fatalf("%s: %d draws, then %d", sampleName, callCount, hooks.CallCount)
			}
		}
	}
}

// The scenario "Empty payload": no write, or empty writes, give the same valid cryptainer.
func TestEmptyPayloadsAndEmptyWrites(t *testing.T) {
	for _, format := range bothFormats {
		for _, sample := range []struct {
			name                     string
			expectedCiphertextLength int
		}{{"nested_all_layer_kinds", 0}, {"minimal_rsa_authenticator", 16},
			{"corpus_2026_cbor_key_ciphertexts_05", -1}} {
			profile := loadSample(t, sample.name)
			options := EncryptorOptions{Format: format, Hooks: newHooks(83)}
			encryptor, _ := NewEncryptor(profile, options)
			withoutWrite, err := encryptor.FinalizeCryptainer()
			if err != nil {
				t.Fatal(err)
			}
			options.Hooks = newHooks(83)
			encryptor, _ = NewEncryptor(profile, options)
			for range 3 {
				if written, err := encryptor.Write(nil); written != 0 || err != nil {
					t.Fatal("empty write")
				}
			}
			withEmptyWrites, _ := encryptor.FinalizeCryptainer()
			if !withoutWrite.Tree().Equal(withEmptyWrites.Tree()) {
				t.Fatal("empty writes changed the cryptainer")
			}
			if textAt(t, withoutWrite.Tree(), "cryptainer_state") != "FINISHED" {
				t.Fatal("state")
			}
			ciphertext := mustPath(t, withoutWrite.Tree(), "payload_ciphertext_struct.ciphertext_value")
			if sample.expectedCiphertextLength >= 0 && bytesLength(t, ciphertext) != sample.expectedCiphertextLength {
				t.Fatalf("%s: %d bytes of ciphertext", sample.name, bytesLength(t, ciphertext))
			}

			// Empty writes between others change nothing either
			options.Hooks = newHooks(83)
			encryptor, _ = NewEncryptor(profile, options)
			for _, chunk := range []string{"ab", "", "cdefgh", ""} {
				_, _ = encryptor.Write([]byte(chunk))
			}
			inPieces, _ := encryptor.FinalizeCryptainer()
			whole := mustEncryptPayload(t, newHooks(83), profile, encryptionSettings{format: format},
				[]byte("abcdefgh"))
			if !inPieces.Tree().Equal(whole.cryptainer) {
				t.Fatal("empty writes between others")
			}
		}
	}
}

// The scenario "ChaCha20-Poly1305 message limit", through the encryptor.
func TestChaCha20Poly1305LimitFailsTheEncryptor(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds") // AES_EAX, then CHACHA20_POLY1305
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(86), PayloadSink: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if !encryptor.pipeline.nodes[1].stream.PresetChaCha20Poly1305DataLength((1<<32 - 1) * 64) {
		t.Fatal("not a ChaCha20-Poly1305 node")
	}
	_, err = encryptor.Write([]byte{1})
	assertKind(t, err, common.ErrInvalidArgument, "one byte beyond the limit")
	_, err = encryptor.Write([]byte{1})
	assertKind(t, err, common.ErrWrongState, "write after the limit")
	_, err = encryptor.FinalizeCryptainer()
	assertKind(t, err, common.ErrWrongState, "FinalizeCryptainer after the limit")
}

// The scenario "FIPS 140-only mode refused up front": the test re-runs itself with GODEBUG=fips140=only.
func TestFIPS140OnlyModeRefusesCreation(t *testing.T) {
	if os.Getenv("WA_FLIGHTBOX_FIPS140_CHILD") != "1" {
		// The platforms of crypto/internal/fips140.Supported (go1.27.4) where any program panics at startup under
		// GODEBUG=fips140=on or only, so that the scenario cannot occur
		switch {
		case runtime.GOARCH == "wasm", runtime.GOOS == "windows" && runtime.GOARCH == "386",
			runtime.GOOS == "openbsd", runtime.GOOS == "aix":
			t.Skipf("Go does not support FIPS 140-3 mode on %s/%s", runtime.GOOS, runtime.GOARCH)
		}
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.Command(executable, "-test.run=^TestFIPS140OnlyModeRefusesCreation$", "-test.v")
		command.Env = append(os.Environ(), "GODEBUG=fips140=only", "WA_FLIGHTBOX_FIPS140_CHILD=1")
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestFIPS140OnlyModeRefusesCreation") {
			t.Fatalf("child run with GODEBUG=fips140=only: %v\n%s", err, output)
		}
		return
	}
	if !fips140.Enforced() {
		t.Fatal("fips140.Enforced() is false under GODEBUG=fips140=only")
	}
	// Profile loading still works: parsing and public-key arithmetic
	profile := loadSample(t, "nested_all_layer_kinds")
	hooks := newHooks(87)
	var sink bytes.Buffer
	encryptor, err := NewEncryptor(profile, EncryptorOptions{Hooks: hooks, PayloadSink: &sink,
		Metadata: sampleMetadata()})
	if encryptor != nil {
		t.Fatal("an encryptor in FIPS 140-only mode")
	}
	assertKind(t, err, common.ErrUnsupportedFeature, "FIPS 140-only mode")
	if hooks.CallCount != 0 || hooks.ClockCallCount != 0 || sink.Len() != 0 {
		t.Fatal("hooks called or bytes written")
	}
}
