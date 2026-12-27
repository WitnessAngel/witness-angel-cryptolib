// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// The cost of writing large maps in WA-CBOR (GO-4): the canonical order of the keys, by length then bytewise, must
// not cost a pass over all the entries per distinct key length.

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// The sizes of the scaling test: mapScalingKeyCount keys of 7 characters, plus mapScalingLongKeyCount longer keys.
const (
	mapScalingKeyCount     = 500_000
	mapScalingLongKeyCount = 2_000
)

// scalingTestMap returns a map of mapScalingKeyCount keys of 7 characters and mapScalingLongKeyCount longer keys:
// each of its own length (from 8 characters on) when distinctLengths is true, else all of their average length, so
// that both maps have the same size.
func scalingTestMap(distinctLengths bool) *Value {
	entries := make([]MapEntry, 0, mapScalingKeyCount+mapScalingLongKeyCount)
	value := NewInteger(1)
	for index := range mapScalingKeyCount {
		entries = append(entries, MapEntry{Key: fmt.Sprintf("k%06d", index), Value: value})
	}
	averageLength := 8 + (mapScalingLongKeyCount-1)/2
	for index := range mapScalingLongKeyCount {
		key := fmt.Sprintf("x%0*d", averageLength-1, index)
		if distinctLengths {
			key = strings.Repeat("x", 8+index)
		}
		entries = append(entries, MapEntry{Key: key, Value: value})
	}
	slices.SortFunc(entries, func(entryA, entryB MapEntry) int { return strings.Compare(entryA.Key, entryB.Key) })
	return NewMapValue(&Map{entries: entries})
}

// fastestWritingTime returns the shortest of three WA-CBOR writings of a tree, and its size.
func fastestWritingTime(tree *Value) (time.Duration, int) {
	fastest, size := time.Duration(-1), 0
	for range 3 {
		start := time.Now()
		size = len(SerializeToBytes(tree, common.FormatCBOR))
		if elapsed := time.Since(start); fastest < 0 || elapsed < fastest {
			fastest = elapsed
		}
	}
	return fastest, size
}

func TestWritingMapsWithManyKeyLengthsTakesLinearTime(t *testing.T) {
	if testing.Short() || testsupport.RaceEnabled {
		t.Skip("timing test, skipped under -short and the race detector")
	}
	oneLength, oneLengthSize := fastestWritingTime(scalingTestMap(false))
	distinctLengths, distinctLengthsSize := fastestWritingTime(scalingTestMap(true))
	t.Logf("%d keys of 7 characters, plus %d longer keys of one length: %v (%d bytes); of distinct lengths: %v "+
		"(%d bytes)", mapScalingKeyCount, mapScalingLongKeyCount, oneLength, oneLengthSize, distinctLengths,
		distinctLengthsSize)
	if distinctLengths > 2*oneLength {
		t.Errorf("%v with %d keys of distinct lengths, more than twice the %v with keys of one length",
			distinctLengths, mapScalingLongKeyCount, oneLength)
	}
}

func TestBothMapWritingPathsGiveTheCanonicalBytes(t *testing.T) {
	// Maps of up to 300 entries, of random keys of up to 40 bytes (some sharing a prefix), written by both paths
	random := rand.New(rand.NewPCG(4, 1))
	for range 300 {
		m := &Map{}
		for range random.IntN(300) {
			key := strings.Repeat("k", random.IntN(3)) + string(rune('a'+random.IntN(4))) +
				strings.Repeat("\x00z\xc3\xa9", random.IntN(10))
			m.Set(key, NewInteger(random.Int64N(1000)))
		}
		var byLength, sorted bytes.Buffer
		for buffer, writeEntries := range map[*bytes.Buffer]func(*bufferedSinkWriter, []MapEntry){
			&byLength: writeCBORMapEntriesByLength, &sorted: writeCBORMapEntriesSorted,
		} {
			writer := &bufferedSinkWriter{sink: buffer}
			writeEntries(writer, m.Entries())
			if err := writer.finish(); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(byLength.Bytes(), sorted.Bytes()) {
			t.Fatalf("%d entries: the paths differ", m.Len())
		}
		// And the whole map is decoded back, its keys in canonical order
		serialized := SerializeToBytes(NewMapValue(m), common.FormatCBOR)
		if decoded, err := DecodeWACBORSubprofileDocument(serialized, 4); err != nil || !decoded.Equal(NewMapValue(m)) {
			t.Fatalf("%d entries: %v", m.Len(), err)
		}
	}
}
