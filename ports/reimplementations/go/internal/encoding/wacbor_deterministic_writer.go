// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// WA-CBOR writer, in the core deterministic encoding of docs/specifications/wa_cbor_document_format.md, byte-identical
// to wacryptolib's dump_to_cbor_bytes(): shortest heads, map keys ordered by their encoding (by length, then
// bytewise), UUIDs as tag 37 around a 16-byte string.

import (
	"cmp"
	"slices"
	"strings"
)

const (
	majorUnsigned = 0
	majorNegative = 1
	majorBytes    = 2
	majorText     = 3
	majorArray    = 4
	majorMap      = 5
	majorTag      = 6
	majorSimple   = 7

	uuidTag = 37
)

func writeCBORHead(writer *bufferedSinkWriter, majorType byte, argument uint64) {
	initial := majorType << 5
	var head [9]byte
	switch {
	case argument < 24:
		writer.writeByte(initial | byte(argument))
		return
	case argument <= 0xFF:
		head[0], head[1] = initial|24, byte(argument)
		writer.write(head[:2])
	case argument <= 0xFFFF:
		head[0], head[1], head[2] = initial|25, byte(argument>>8), byte(argument)
		writer.write(head[:3])
	case argument <= 0xFFFFFFFF:
		head[0] = initial | 26
		for index := 0; index < 4; index++ {
			head[1+index] = byte(argument >> (8 * (3 - index)))
		}
		writer.write(head[:5])
	default:
		head[0] = initial | 27
		for index := 0; index < 8; index++ {
			head[1+index] = byte(argument >> (8 * (7 - index)))
		}
		writer.write(head[:9])
	}
}

func writeCBORNode(writer *bufferedSinkWriter, node *Value) {
	if writer.failure != nil {
		return // The sink has failed: the rest of the tree is not encoded
	}
	switch node.Kind {
	case KindNull:
		writer.writeByte(0xF6)
	case KindBool:
		if node.Bool {
			writer.writeByte(0xF5)
		} else {
			writer.writeByte(0xF4)
		}
	case KindInteger:
		if node.Integer >= 0 {
			writeCBORHead(writer, majorUnsigned, uint64(node.Integer))
		} else {
			// -1 - n, without overflow for the smallest int64
			writeCBORHead(writer, majorNegative, uint64(-(node.Integer + 1)))
		}
	case KindText:
		writeCBORHead(writer, majorText, uint64(len(node.Text)))
		writer.writeString(node.Text)
	case KindBytes:
		writeCBORHead(writer, majorBytes, uint64(len(node.Bytes)))
		writer.write(node.Bytes)
	case KindUUID:
		writeCBORHead(writer, majorTag, uuidTag)
		writeCBORHead(writer, majorBytes, uint64(len(node.UUID)))
		writer.write(node.UUID[:])
	case KindArray:
		writeCBORHead(writer, majorArray, uint64(len(node.Items)))
		for _, item := range node.Items {
			writeCBORNode(writer, item)
		}
	case KindMap:
		writeCBORMap(writer, node.Map.Entries())
	}
}

// smallMapEntryCount is the largest map written without sorting its entries.
const smallMapEntryCount = 16

func writeCBORMapEntry(writer *bufferedSinkWriter, entry *MapEntry) {
	writeCBORHead(writer, majorText, uint64(len(entry.Key)))
	writer.writeString(entry.Key)
	writeCBORNode(writer, entry.Value)
}

func writeCBORMap(writer *bufferedSinkWriter, entries []MapEntry) {
	// Canonical order: by encoded key, that is by key length, then bytewise. Entries are kept sorted bytewise, so the
	// keys of each length are written in their stored order. A small map, or one whose keys all have one length, is
	// written with one pass per distinct key length (no allocation); a larger one after one sort of its entry indexes,
	// so that the cost stays O(n log n) whatever the number of distinct key lengths.
	writeCBORHead(writer, majorMap, uint64(len(entries)))
	if len(entries) > smallMapEntryCount && !keysHaveOneLength(entries) {
		writeCBORMapEntriesSorted(writer, entries)
	} else {
		writeCBORMapEntriesByLength(writer, entries)
	}
}

// writeCBORMapEntriesByLength writes the entries in canonical order with two passes over them per distinct key
// length, without allocating.
func writeCBORMapEntriesByLength(writer *bufferedSinkWriter, entries []MapEntry) {
	writtenCount := 0
	previousLength := -1
	for writtenCount < len(entries) {
		currentLength := -1
		for _, entry := range entries {
			if len(entry.Key) > previousLength && (currentLength < 0 || len(entry.Key) < currentLength) {
				currentLength = len(entry.Key)
			}
		}
		if currentLength < 0 {
			break
		}
		for index := range entries {
			if len(entries[index].Key) == currentLength {
				writeCBORMapEntry(writer, &entries[index])
				writtenCount++
			}
		}
		previousLength = currentLength
	}
}

// writeCBORMapEntriesSorted writes the entries in canonical order after sorting their indexes by (key length, key
// bytes) once.
func writeCBORMapEntriesSorted(writer *bufferedSinkWriter, entries []MapEntry) {
	order := make([]int, len(entries))
	for index := range order {
		order[index] = index
	}
	slices.SortFunc(order, func(indexA, indexB int) int {
		keyA, keyB := entries[indexA].Key, entries[indexB].Key
		if lengthOrder := cmp.Compare(len(keyA), len(keyB)); lengthOrder != 0 {
			return lengthOrder
		}
		return strings.Compare(keyA, keyB)
	})
	for _, index := range order {
		writeCBORMapEntry(writer, &entries[index])
	}
}

// keysHaveOneLength tells whether all the keys of entries have the same length, their stored order being then the
// canonical one.
func keysHaveOneLength(entries []MapEntry) bool {
	for index := 1; index < len(entries); index++ {
		if len(entries[index].Key) != len(entries[0].Key) {
			return false
		}
	}
	return true
}
