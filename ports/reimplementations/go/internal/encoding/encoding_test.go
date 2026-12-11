// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func serialize(tree *Value, format common.DocumentFormat) []byte {
	var output bytes.Buffer
	if err := WriteDocument(tree, format, &output); err != nil {
		panic(err)
	}
	return output.Bytes()
}

func kindOf(err error) common.ErrorKind {
	if err == nil {
		return 0
	}
	return common.KindOf(err)
}

// Secret buffer (task 3.2): a growth clears the old block, a wipe clears the whole block.
func TestSecretBufferClearsTheOldBlockOnGrowth(t *testing.T) {
	buffer := NewSecretBuffer(0)
	secret := bytes.Repeat([]byte{0xA5}, 40)
	_, _ = buffer.Write(secret)
	oldBlock := buffer.capacityBlock()
	if len(oldBlock) != 64 {
		t.Fatalf("first block of %d bytes", len(oldBlock))
	}
	_, _ = buffer.Write(bytes.Repeat([]byte{0x5A}, 100))
	if !bytes.Equal(oldBlock, make([]byte, len(oldBlock))) {
		t.Errorf("old block not cleared: %x", oldBlock)
	}
	if !bytes.Equal(buffer.Bytes()[:40], secret) || buffer.Len() != 140 {
		t.Errorf("content lost")
	}
	block := buffer.capacityBlock()
	buffer.Wipe()
	if !bytes.Equal(block, make([]byte, len(block))) || buffer.Len() != 0 {
		t.Errorf("buffer not wiped")
	}
}

// Value tree (task 3.3): clones share nothing with their source, maps stay sorted.
func TestCloneDoesNotAliasItsSource(t *testing.T) {
	source := NewMapValue(NewMap(
		MapEntry{"b", NewBytes([]byte{1, 2, 3})},
		MapEntry{"a", NewArray(NewInteger(1), NewEmptyMapValue())},
	))
	clone := source.Clone()
	if !clone.Equal(source) {
		t.Fatal("clone differs")
	}
	clone.Get("b").Bytes[0] = 9
	clone.Get("a").Items[1].Map.Set("x", NewNull())
	clone.Map.Set("c", NewBool(true))
	if source.Get("b").Bytes[0] != 1 || source.Get("a").Items[1].Map.Len() != 0 || source.Map.Has("c") {
		t.Error("clone aliases its source")
	}
	if keys := []string{clone.Map.Entries()[0].Key, clone.Map.Entries()[1].Key, clone.Map.Entries()[2].Key}; strings.Join(keys, "") != "abc" {
		t.Errorf("map not sorted: %v", keys)
	}
	if clone.Map.Insert("a", NewNull()) {
		t.Error("duplicate key inserted")
	}
	if removed := clone.Map.Remove("a"); removed == nil || clone.Map.Has("a") {
		t.Error("remove failed")
	}
}

// Document tree constraints (task 3.3): depth and keyword maps.
func TestDocumentTreeConstraints(t *testing.T) {
	nested := NewEmptyMapValue()
	for range 4 {
		nested = NewArray(nested)
	}
	if err := CheckDocumentTreeConstraints(nested, 5); err != nil {
		t.Errorf("depth 5 refused: %v", err)
	}
	if kindOf(CheckDocumentTreeConstraints(nested, 4)) != common.ErrNestingTooDeep {
		t.Error("depth 5 accepted under a limit of 4")
	}
	for _, keyword := range extendedJSONKeywords {
		tree := NewMapValue(NewMap(MapEntry{"meta", NewMapValue(NewMap(MapEntry{keyword, NewText("x")}))}))
		if kindOf(CheckDocumentTreeConstraints(tree, 64)) != common.ErrInvalidProfile {
			t.Errorf("keyword map %s accepted", keyword)
		}
	}
	twoKeys := NewMapValue(NewMap(MapEntry{"$uuid", NewText("x")}, MapEntry{"other", NewNull()}))
	if err := CheckDocumentTreeConstraints(twoKeys, 64); err != nil {
		t.Errorf("two-key map with a keyword refused: %v", err)
	}
}

// Base64 (task 3.4): RFC 4648 section 10, and equality with encoding/base64 on random inputs of 0 to 300 bytes.
func TestBase64Encoder(t *testing.T) {
	encode := func(input []byte) string {
		var output bytes.Buffer
		writer := &bufferedSinkWriter{sink: &output}
		writeBase64(writer, input)
		if err := writer.finish(); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}
	rfcVectors := map[string]string{"": "", "f": "Zg==", "fo": "Zm8=", "foo": "Zm9v", "foob": "Zm9vYg==",
		"fooba": "Zm9vYmE=", "foobar": "Zm9vYmFy"}
	for input, expected := range rfcVectors {
		if got := encode([]byte(input)); got != expected {
			t.Errorf("%q: %q, expected %q", input, got, expected)
		}
	}
	generator := rand.New(rand.NewPCG(1, 2))
	for length := 0; length <= 300; length++ {
		input := make([]byte, length)
		for index := range input {
			input[index] = byte(generator.Uint32())
		}
		if got, expected := encode(input), base64.StdEncoding.EncodeToString(input); got != expected {
			t.Fatalf("length %d: %s, expected %s", length, got, expected)
		}
	}
	for value := uint32(0); value < 64; value++ {
		if base64Symbol(value) != "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[value] {
			t.Errorf("symbol %d", value)
		}
	}
}

// Writers (tasks 3.4 and 3.5): every expected output of writer_expected_outputs.json, in both formats.
func TestWritersGiveTheBytesOfWacryptolib(t *testing.T) {
	samples, err := testsupport.LoadWriterExpectedOutputs()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, sample := range samples {
		names[sample.Name] = true
		tree, err := DecodeWACBORSubprofileDocument(sample.UnsortedInputCBOR, 64)
		if err != nil {
			t.Fatalf("%s not decoded: %v", sample.Name, err)
		}
		if got := string(serialize(tree, common.FormatExtendedJSON)); got != sample.ExpectedExtendedJSON {
			t.Errorf("Extended JSON of %s:\n%s\nexpected\n%s", sample.Name, got, sample.ExpectedExtendedJSON)
		}
		if got := serialize(tree, common.FormatCBOR); !bytes.Equal(got, sample.ExpectedWACBOR) {
			t.Errorf("WA-CBOR of %s:\n%x\nexpected\n%x", sample.Name, got, []byte(sample.ExpectedWACBOR))
		}
	}
	for _, name := range []string{"symkey_aes_cbc", "key_struct_with_metadata", "nested_cipherdict", "shard_tuple",
		"text_escapes_and_key_orders"} {
		if !names[name] {
			t.Errorf("missing writer sample %s", name)
		}
	}
}

// Extended JSON escapes (task 3.4): "Café ☕", U+E000 before U+1F600, a non-BMP character, controls.
func TestExtendedJSONEscapesAndKeyOrder(t *testing.T) {
	tree := NewMapValue(NewMap(
		MapEntry{"\U0001F600", NewText("Café ☕")},
		MapEntry{"\uE000", NewText("a/b\"\\\b\f\n\r\t\x00\x7f")},
	))
	got := string(serialize(tree, common.FormatExtendedJSON))
	expected := `{"\ue000": "a/b\"\\\b\f\n\r\t\u0000\u007f", "\ud83d\ude00": "Caf\u00e9 \u2615"}`
	if got != expected {
		t.Errorf("%s\nexpected\n%s", got, expected)
	}
	integers := NewArray(NewInteger(-9223372036854775808), NewInteger(9223372036854775807), NewInteger(0),
		NewInteger(-1))
	if got := string(serialize(integers, common.FormatExtendedJSON)); got != "[-9223372036854775808, 9223372036854775807, 0, -1]" {
		t.Error(got)
	}
	if got := hex.EncodeToString(serialize(integers, common.FormatCBOR)); got != "843b7fffffffffffffff1b7fffffffffffffff0020" {
		t.Error(got)
	}
}

// WA-CBOR decoder (tasks 3.5 and 3.6): every vector of wacbor_specification_vectors.json with its class; accepted
// deterministic ones are written back to the same bytes.
func TestWACBORSpecificationVectors(t *testing.T) {
	vectors, err := testsupport.LoadWACBORSpecificationVectors()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, vector := range vectors {
		counts[vector.Expectation]++
		tree, err := DecodeWACBORSubprofileDocument(vector.CBOR, 64)
		kind := kindOf(err)
		switch vector.Expectation {
		case "accepted":
			if err != nil {
				t.Errorf("%s not decoded: %v", vector.Name, err)
				continue
			}
			if vector.IsDeterministic {
				if got := serialize(tree, common.FormatCBOR); !bytes.Equal(got, vector.CBOR) {
					t.Errorf("%s written back as %x", vector.Name, got)
				}
			}
			if vector.ExtJSON == nil || string(serialize(tree, common.FormatExtendedJSON)) != *vector.ExtJSON {
				t.Errorf("Extended JSON of %s: %s", vector.Name, serialize(tree, common.FormatExtendedJSON))
			}
		case "unsupported":
			if kind != common.ErrUnsupportedType {
				t.Errorf("%s: %v", vector.Name, err)
			}
		case "decoding_error":
			if kind != common.ErrDecodingError {
				t.Errorf("%s: %v", vector.Name, err)
			}
		case "unsupported_or_decoding_error":
			if kind != common.ErrUnsupportedType && kind != common.ErrDecodingError {
				t.Errorf("%s: %v", vector.Name, err)
			}
		case "nesting_too_deep":
			if kind != common.ErrNestingTooDeep {
				t.Errorf("%s: %v", vector.Name, err)
			}
		default:
			t.Errorf("unknown expectation %s of %s", vector.Expectation, vector.Name)
		}
	}
	for _, expectation := range []string{"accepted", "unsupported", "decoding_error", "nesting_too_deep"} {
		if counts[expectation] == 0 {
			t.Errorf("no vector with expectation %s", expectation)
		}
	}
}

func TestDecodingAppliesTheDepthLimit(t *testing.T) {
	cbor := append(bytes.Repeat([]byte{0x81}, 9), 0x00) // [[[[[[[[[0]]]]]]]]]: 9 arrays
	if _, err := DecodeWACBORSubprofileDocument(cbor, 64); err != nil {
		t.Error(err)
	}
	if _, err := DecodeWACBORSubprofileDocument(cbor, 8); kindOf(err) != common.ErrNestingTooDeep {
		t.Error(err)
	}
	if _, err := DecodeWACBORSubprofileDocument(cbor[1:], 8); err != nil {
		t.Error(err)
	}
}

// A 1 KiB input claiming a 2^60-byte string fails without allocating it (task 3.6), and so do huge counts.
func TestHugeClaimedLengthsFailWithoutAllocation(t *testing.T) {
	claims := map[string][]byte{
		"bytes": {0x81, 0x5B, 0x10, 0, 0, 0, 0, 0, 0, 0},
		"text":  {0x81, 0x7B, 0x10, 0, 0, 0, 0, 0, 0, 0},
		"array": {0x9B, 0x10, 0, 0, 0, 0, 0, 0, 0},
		"map":   {0xBB, 0x10, 0, 0, 0, 0, 0, 0, 0},
	}
	for name, head := range claims {
		input := append(append([]byte(nil), head...), make([]byte, 1024-len(head))...)
		allocations := testing.AllocsPerRun(10, func() {
			if _, err := DecodeWACBORSubprofileDocument(input, 64); kindOf(err) != common.ErrDecodingError {
				t.Errorf("%s: %v", name, err)
			}
		})
		if allocations > 4 {
			t.Errorf("%s: %.0f allocations", name, allocations)
		}
	}
}

func TestSinkFailureIsWrapped(t *testing.T) {
	failure := errors.New("disk full")
	err := WriteDocument(NewMapValue(NewMap(MapEntry{"a", NewBytes(make([]byte, 300))})), common.FormatCBOR,
		failingWriter{failure})
	if !errors.Is(err, common.ErrSinkWriteFailure) || !errors.Is(err, failure) {
		t.Errorf("%v", err)
	}
}

// Once the sink has failed, the writers stop walking their tree (C-14 of the pending C fixes, design.md): the nil
// item placed after a value long enough to make the sink fail is never reached, while a writer still walking would
// dereference it.
func TestWritersStopWalkingTheTreeOnceTheSinkHasFailed(t *testing.T) {
	failure := errors.New("disk full")
	for _, format := range []common.DocumentFormat{common.FormatExtendedJSON, common.FormatCBOR} {
		for _, longValue := range []*Value{NewBytes(make([]byte, 4*bufferedSinkWriterSize)),
			NewText(strings.Repeat("x", 4*bufferedSinkWriterSize))} {
			tree := NewMapValue(NewMap(MapEntry{"a", NewArray(longValue, nil)}))
			err := WriteDocument(tree, format, failingWriter{failure})
			if !errors.Is(err, common.ErrSinkWriteFailure) || !errors.Is(err, failure) {
				t.Errorf("%v: %v", format, err)
			}
		}
	}
}

// Once the sink has failed, the base64 encoder of Extended JSON stops at the next group: a large byte string is
// then abandoned in far less time than it takes to encode it into a working sink.
func TestBase64EncodingStopsOnceTheSinkHasFailed(t *testing.T) {
	tree := NewBytes(make([]byte, 24<<20))
	start := time.Now()
	if err := WriteDocument(tree, common.FormatExtendedJSON, io.Discard); err != nil {
		t.Fatal(err)
	}
	encodingDuration := time.Since(start)
	start = time.Now()
	err := WriteDocument(tree, common.FormatExtendedJSON, failingWriter{errors.New("disk full")})
	failingDuration := time.Since(start)
	if !errors.Is(err, common.ErrSinkWriteFailure) {
		t.Fatal(err)
	}
	if failingDuration*10 > encodingDuration {
		t.Fatalf("%v to abandon a byte string that takes %v to encode", failingDuration, encodingDuration)
	}
}

type failingWriter struct{ err error }

func (writer failingWriter) Write([]byte) (int, error) { return 0, writer.err }

// Native metadata (task 3.7): every accepted Go type, rejected types with their location, a self-containing map, and
// a caller mutation after conversion.
func TestNativeMetadataConversion(t *testing.T) {
	blob := []byte{1, 2, 3}
	native := map[string]any{
		"nil": nil, "bool": true, "int": int(-1), "int8": int8(-8), "int16": int16(-16), "int32": int32(-32),
		"int64": int64(-64), "uint": uint(1), "uint8": uint8(8), "uint16": uint16(16), "uint32": uint32(32),
		"uint64": uint64(1<<63 - 1), "string": "Café", "bytes": blob, "uuid": common.UUID{1},
		"array": []any{int64(1), "x"}, "map": map[string]any{"k": "v"},
	}
	tree, err := ConvertNativeMetadata(native, 63)
	if err != nil {
		t.Fatal(err)
	}
	blob[0] = 9
	native["map"].(map[string]any)["k"] = "changed"
	expected := `{"array": [1, "x"], "bool": true, "bytes": {"$binary": {"base64": "AQID", "subType": "00"}}, ` +
		`"int": -1, "int16": -16, "int32": -32, "int64": -64, "int8": -8, "map": {"k": "v"}, "nil": null, ` +
		`"string": "Caf\u00e9", "uint": 1, "uint16": 16, "uint32": 32, "uint64": 9223372036854775807, "uint8": 8, ` +
		`"uuid": {"$uuid": "01000000000000000000000000000000"}}`
	if got := string(serialize(tree, common.FormatExtendedJSON)); got != expected {
		t.Errorf("%s", got)
	}
	if back := ToNative(tree).(map[string]any); back["int64"] != int64(-64) || back["uuid"] != (common.UUID{1}) {
		t.Errorf("%v", back)
	}
	rejected := map[string]struct {
		native   any
		kind     common.ErrorKind
		location string
	}{
		"float":          {map[string]any{"a": map[string]any{"b": 1.5}}, common.ErrUnsupportedType, "a.b"},
		"float32":        {map[string]any{"a": []any{int64(1), float32(1)}}, common.ErrUnsupportedType, "a[1]"},
		"uint64 too big": {map[string]any{"n": uint64(1 << 63)}, common.ErrUnsupportedType, "n"},
		"struct":         {map[string]any{"s": struct{}{}}, common.ErrUnsupportedType, "s"},
		"other map type": {map[string]any{"m": map[string]string{}}, common.ErrUnsupportedType, "m"},
		"invalid UTF-8":  {map[string]any{"t": "\xff"}, common.ErrInvalidProfile, "t"},
		// Keys are escaped in locations as in device profiles (C-3 of the pending C fixes, design.md)
		"invalid key": {map[string]any{"\xff": nil}, common.ErrInvalidProfile, `\xFF`},
		"dotted key":  {map[string]any{"a.b c": map[string]any{"d": 1.5}}, common.ErrUnsupportedType, `a\x2Eb\x20c.d`},
		"keyword map": {map[string]any{"x": map[string]any{"$uuid": "0123"}}, common.ErrInvalidProfile, "x"},
	}
	for name, sample := range rejected {
		_, err := ConvertNativeMetadata(sample.native, 63)
		if kindOf(err) != sample.kind || common.LocationOf(err) != sample.location {
			t.Errorf("%s: %v at %q", name, err, common.LocationOf(err))
		}
	}
	cyclic := map[string]any{}
	cyclic["self"] = cyclic
	if _, err := ConvertNativeMetadata(cyclic, 63); kindOf(err) != common.ErrNestingTooDeep {
		t.Errorf("cyclic map: %v", err)
	}
	cyclicSlice := []any{nil}
	cyclicSlice[0] = cyclicSlice
	if _, err := ConvertNativeMetadata(map[string]any{"a": cyclicSlice}, 63); kindOf(err) != common.ErrNestingTooDeep {
		t.Errorf("cyclic slice: %v", err)
	}
}
