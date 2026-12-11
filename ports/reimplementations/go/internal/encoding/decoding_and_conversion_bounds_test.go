// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Bounds of the decoder and of the native metadata conversion, from the review of 2026-11-23 (design.md): the
// node count of converted metadata, nil containers, map building in any key order, and allocations independent of
// claimed container counts.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// A map or slice referenced several times is copied at each reference, and the node count is capped, so that 41
// objects standing for 2^40 nodes fail fast with the out-of-memory error, while a tree of exactly
// MaxMetadataNodeCount nodes converts.
func TestNativeMetadataNodeCountIsCapped(t *testing.T) {
	var shared any = int64(1)
	for range 40 {
		shared = []any{shared, shared}
	}
	start := time.Now()
	_, err := ConvertNativeMetadata(map[string]any{"a": shared}, 63)
	if kindOf(err) != common.ErrOutOfMemory {
		t.Fatalf("shared sub-trees: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("shared sub-trees refused after %v", elapsed)
	}
	// A slice referenced twice is copied twice, the copies sharing nothing
	pair := []any{"x"}
	tree, err := ConvertNativeMetadata(map[string]any{"a": pair, "b": pair}, 63)
	if err != nil || tree.Get("a").Items[0] == tree.Get("b").Items[0] || !tree.Get("a").Equal(tree.Get("b")) {
		t.Fatalf("a slice referenced twice: %v", err)
	}
	// The map, the array and MaxMetadataNodeCount - 2 items: accepted; one more item is refused at its location
	items := make([]any, MaxMetadataNodeCount-2)
	for index := range items {
		items[index] = true
	}
	if _, err := ConvertNativeMetadata(map[string]any{"a": items}, 63); err != nil {
		t.Fatalf("%d nodes: %v", MaxMetadataNodeCount, err)
	}
	_, err = ConvertNativeMetadata(map[string]any{"a": append(items, true)}, 63)
	if kindOf(err) != common.ErrOutOfMemory || common.LocationOf(err) != fmt.Sprintf("a[%d]", len(items)) {
		t.Fatalf("%d nodes: %v at %q", MaxMetadataNodeCount+1, err, common.LocationOf(err))
	}
}

// Nested nil maps, slices and byte slices are empty containers (a top-level nil map is no metadata: see the core).
func TestNestedNilContainersAreEmpty(t *testing.T) {
	tree, err := ConvertNativeMetadata(map[string]any{"m": map[string]any(nil), "s": []any(nil), "b": []byte(nil)},
		63)
	if err != nil {
		t.Fatal(err)
	}
	expected := `{"b": {"$binary": {"base64": "", "subType": "00"}}, "m": {}, "s": []}`
	if got := string(serialize(tree, common.FormatExtendedJSON)); got != expected {
		t.Fatalf("%s", got)
	}
}

// cborMapOfKeys returns a WA-CBOR map of the given keys (shorter than 24 bytes), in that order, each with the value
// 0.
func cborMapOfKeys(keys []string) []byte {
	document := []byte{0xBA, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(document[1:], uint32(len(keys)))
	for _, key := range keys {
		document = append(append(append(document, 0x60|byte(len(key))), key...), 0x00)
	}
	return document
}

// Review finding 4: a map is built in O(n log n) whatever the order of its keys (100k keys in descending order took
// 6 s with a sorted insertion per key), into the same sorted map as in ascending order.
func TestMapsInAnyKeyOrderDecodeQuickly(t *testing.T) {
	const keyCount = 100_000
	ascending := make([]string, keyCount)
	for index := range ascending {
		ascending[index] = fmt.Sprintf("%08d", index)
	}
	descending := make([]string, keyCount)
	for index := range descending {
		descending[index] = ascending[keyCount-1-index]
	}
	rotated := append(append([]string(nil), ascending[1:]...), ascending[0])
	expected, err := DecodeWACBORSubprofileDocument(cborMapOfKeys(ascending), 64)
	if err != nil {
		t.Fatal(err)
	}
	entries := expected.Map.Entries()
	for index := 1; index < len(entries); index++ {
		if entries[index-1].Key >= entries[index].Key {
			t.Fatal("decoded map not sorted")
		}
	}
	for name, keys := range map[string][]string{"descending": descending, "rotated": rotated} {
		start := time.Now()
		decoded, err := DecodeWACBORSubprofileDocument(cborMapOfKeys(keys), 64)
		elapsed := time.Since(start)
		if err != nil || !decoded.Equal(expected) {
			t.Fatalf("%s keys: %v", name, err)
		}
		if elapsed > time.Second {
			t.Fatalf("%d %s keys decoded in %v", keyCount, name, elapsed)
		}
	}
}

// Duplicate keys are found in any order, as each key arrives, before its value is decoded, and decoded maps are
// sorted: random key sequences checked against these rules, then the precedence of a duplicate over the value after
// it, and the keyword map check after sorting.
func TestMapKeysAreCheckedAndSortedInAnyOrder(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 8))
	for range 2000 {
		keys := make([]string, random.IntN(40))
		seen := map[string]bool{}
		hasDuplicate := false
		for index := range keys {
			keys[index] = string(rune('a' + random.IntN(26)))
			if random.IntN(4) == 0 {
				keys[index] += string(rune('a' + random.IntN(26)))
			}
			hasDuplicate = hasDuplicate || seen[keys[index]]
			seen[keys[index]] = true
		}
		decoded, err := DecodeWACBORSubprofileDocument(cborMapOfKeys(keys), 64)
		if hasDuplicate {
			if kindOf(err) != common.ErrDecodingError {
				t.Fatalf("keys %v: %v", keys, err)
			}
			continue
		}
		if err != nil || decoded.Map.Len() != len(keys) {
			t.Fatalf("keys %v: %v", keys, err)
		}
		entries := decoded.Map.Entries()
		for index := 1; index < len(entries); index++ {
			if entries[index-1].Key >= entries[index].Key {
				t.Fatalf("keys %v: not sorted", keys)
			}
		}
		for _, key := range keys {
			if decoded.Get(key) == nil {
				t.Fatalf("keys %v: no %s", keys, key)
			}
		}
	}
	for name, sample := range map[string]struct {
		document []byte
		kind     common.ErrorKind
	}{
		// {"b": 0, "a": 0, "b": 1.5}: the duplicate is reported, not the float after it
		"duplicate before a float": {[]byte{0xA3, 0x61, 'b', 0x00, 0x61, 'a', 0x00, 0x61, 'b', 0xF9, 0x3E, 0x00},
			common.ErrDecodingError},
		// {"b": 0, "a": 1.5}: out of order, the float is reported
		"float out of order": {[]byte{0xA2, 0x61, 'b', 0x00, 0x61, 'a', 0xF9, 0x3E, 0x00}, common.ErrUnsupportedType},
		// {"b": 0, "a": 0, "a": 0}: a duplicate of a key that arrived out of order
		"duplicate out of order": {[]byte{0xA3, 0x61, 'b', 0x00, 0x61, 'a', 0x00, 0x61, 'a', 0x00},
			common.ErrDecodingError},
		// {"$uuid": 0}: an Extended JSON keyword map
		"keyword map": {[]byte{0xA1, 0x65, '$', 'u', 'u', 'i', 'd', 0x00}, common.ErrDecodingError},
	} {
		if _, err := DecodeWACBORSubprofileDocument(sample.document, 64); kindOf(err) != sample.kind {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Review note: containers reserve at most a small capacity before their items are read, so that 63 nested maps
// (then arrays) each claiming the rest of a 1 MiB input do not allocate hundreds of megabytes (793 MB, 756 times the
// input, when each reserved its claimed count). Items actually decoded still cost a node each (about 100 bytes for
// a one-byte integer), which this input avoids.
func TestNestedClaimedCountsDoNotAmplifyAllocations(t *testing.T) {
	const levelCount = 63
	for _, container := range []struct {
		name         string
		head         byte
		key          []byte
		entryDivisor int
	}{{"maps", 0xBB, []byte{0x60}, 2}, {"arrays", 0x9B, nil, 1}} {
		levelLength := 9 + len(container.key)
		// The filler is break codes, so that the innermost container fails at its first item
		document := bytes.Repeat([]byte{breakByte}, levelCount*levelLength+1<<20)
		for level := range levelCount {
			offset := level * levelLength
			document[offset] = container.head
			binary.BigEndian.PutUint64(document[offset+1:], uint64((len(document)-offset-9)/container.entryDivisor))
			copy(document[offset+9:], container.key)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, err := DecodeWACBORSubprofileDocument(document, 64)
		runtime.ReadMemStats(&after)
		if kindOf(err) != common.ErrDecodingError {
			t.Fatalf("%s: %v", container.name, err)
		}
		// Each level reserves at most 64 entries: far below the size of the input, allowed for runtime noise
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > uint64(len(document)) {
			t.Fatalf("%s: %d bytes allocated for an input of %d bytes", container.name, allocated, len(document))
		}
	}
}

// Duplicate keys in any position of the key order, ported from the Rust decoder tests of the pending fixes (RS-3,
// design.md); a key and one of its prefixes are different keys.
func TestDuplicateKeysAreFoundInAnyKeyOrder(t *testing.T) {
	for _, document := range []string{"\xA3\x61b\x00\x61a\x00\x61b\x00", "\xA4\x61c\x00\x61a\x00\x61b\x00\x61a\x00",
		"\xA4\x61a\x00\x61b\x00\x61c\x00\x61c\x00"} {
		if _, err := DecodeWACBORSubprofileDocument([]byte(document), 64); kindOf(err) != common.ErrDecodingError {
			t.Errorf("%x: %v", document, err)
		}
	}
	decoded, err := DecodeWACBORSubprofileDocument([]byte("\xA3\x62ab\x00\x61a\x01\x60\x02"), 64)
	if err != nil {
		t.Fatal(err)
	}
	entries := decoded.Map.Entries()
	if len(entries) != 3 || entries[0].Key != "" || entries[0].Value.Integer != 2 || entries[1].Key != "a" ||
		entries[1].Value.Integer != 1 || entries[2].Key != "ab" || entries[2].Value.Integer != 0 {
		t.Fatalf("entries %v", entries)
	}
}

// A duplicate key is the fault reported when it is read before another fault, whatever the kind of the latter: the
// order of the checks is part of the verdicts shared with the C and Rust decoders (RS-3, ported from Rust).
func TestADuplicateKeyIsReportedBeforeTheFaultsThatFollowIt(t *testing.T) {
	const halfFloat = "\xF9\x3C\x00"
	tooDeep := strings.Repeat("\x81", 70)
	for _, test := range []struct {
		name, document string
		kind           common.ErrorKind
	}{
		{"duplicate before a half float", "\xA2\x61a\x00\x61a" + halfFloat, common.ErrDecodingError},
		{"duplicate before a later half float", "\xA4\x61a\x00\x61b\x00\x61a\x00\x61c" + halfFloat,
			common.ErrDecodingError},
		{"duplicate before an indefinite-length key", "\xA4\x61a\x00\x61b\x00\x61a\x00\x7F\x61c\xFF\x00",
			common.ErrDecodingError},
		{"duplicate before a map holding a half float", "\xA2\x61a\x00\x61a\xA1\x61x" + halfFloat,
			common.ErrDecodingError},
		{"duplicate above a too deep value", "\xA2\x61a\x00\x61a" + tooDeep, common.ErrDecodingError},
		{"duplicate cut after its key", "\xA2\x61a\x00\x61a", common.ErrDecodingError},
		{"duplicate before a missing entry", "\xA3\x61a\x00\x61a\x00", common.ErrDecodingError},
		{"half float before a duplicate", "\xA3\x61a\x00\x61b" + halfFloat + "\x61a\x00", common.ErrUnsupportedType},
		{"map holding a half float before a duplicate", "\xA3\x61a\x00\x61b\xA1\x61x" + halfFloat + "\x61a\x00",
			common.ErrUnsupportedType},
		{"too deep value before a duplicate", "\xA3\x61a\x00\x61b" + tooDeep + "\x61a\x00", common.ErrNestingTooDeep},
		{"indefinite-length key without duplicate", "\xA2\x61a\x00\x7F\x61c\xFF\x00", common.ErrUnsupportedType},
		{"duplicate inside an inner map", "\xA2\x61m\xA2\x61a\x00\x61a" + halfFloat + "\x61z" + halfFloat,
			common.ErrDecodingError},
	} {
		if _, err := DecodeWACBORSubprofileDocument([]byte(test.document), 64); kindOf(err) != test.kind {
			t.Errorf("%s: %v, expected %s", test.name, err, test.kind.StatusName())
		}
	}
}
