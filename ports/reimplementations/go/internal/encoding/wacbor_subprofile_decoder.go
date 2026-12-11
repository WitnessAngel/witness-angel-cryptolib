// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Decoder of the WA-CBOR sub-profile of device profiles (null, booleans, integers within int64, text, bytes, UUIDs,
// arrays and maps with text keys), with the accepted, unsupported and invalid classes of the C and Rust decoders,
// checked in the same order. Lengths are checked against the remaining input before anything is allocated, and
// containers reserve at most maximumReservedContainerCapacity entries before their items are read, so a decoded
// document allocates at most a small constant factor of its size; an explicit depth counter bounds recursion, and
// maps are built in time O(n log n) whatever the order of their keys.

import (
	"math"
	"sort"
	"unicode/utf8"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

const (
	breakByte          = 0xFF
	indefiniteLength   = 31
	datetimeTextTag    = 0
	positiveBignumTag  = 2
	negativeBignumTag  = 3
	decimalFractionTag = 4
	selfDescribedTag   = 55799
)

// maximumReservedContainerCapacity bounds the capacity reserved for an array or a map from its claimed count, beyond
// which the slice grows as items are decoded: a hostile document then allocates at most a small multiple of its
// size, whatever its nesting.
const maximumReservedContainerCapacity = 64

func decodingError() error   { return common.NewError(common.ErrDecodingError) }
func unsupportedType() error { return common.NewError(common.ErrUnsupportedType) }

type cborHead struct {
	majorType             byte
	additionalInformation byte
	argument              uint64 // Meaningless for indefinite lengths
}

type cborDecoder struct {
	data         []byte // What remains to decode
	maximumDepth int
}

func (decoder *cborDecoder) take(length uint64) ([]byte, error) {
	if length > uint64(len(decoder.data)) {
		return nil, decodingError()
	}
	taken := decoder.data[:length]
	decoder.data = decoder.data[length:]
	return taken, nil
}

func (decoder *cborDecoder) readHead() (cborHead, error) {
	initialBytes, err := decoder.take(1)
	if err != nil {
		return cborHead{}, err // Truncated
	}
	initial := initialBytes[0]
	head := cborHead{majorType: initial >> 5, additionalInformation: initial & 0x1F}
	switch {
	case head.additionalInformation < 24:
		head.argument = uint64(head.additionalInformation)
	case head.additionalInformation <= 27:
		argumentBytes, err := decoder.take(uint64(1) << (head.additionalInformation - 24))
		if err != nil {
			return cborHead{}, err
		}
		for _, b := range argumentBytes {
			head.argument = head.argument<<8 | uint64(b)
		}
	case head.additionalInformation != indefiniteLength:
		return cborHead{}, decodingError() // Reserved additional information 28..30
	}
	return head, nil
}

func (decoder *cborDecoder) peekHead() (cborHead, error) {
	probe := *decoder
	return probe.readHead()
}

// readStringContent returns the content of a definite-length byte or text string, bounds-checked.
func (decoder *cborDecoder) readStringContent(head cborHead) ([]byte, error) {
	if head.additionalInformation == indefiniteLength {
		return nil, unsupportedType()
	}
	content, err := decoder.take(head.argument)
	if err != nil {
		return nil, err
	}
	if head.majorType == majorText && !utf8.Valid(content) {
		return nil, decodingError()
	}
	return content, nil
}

func (decoder *cborDecoder) decodeArray(head cborHead, depth int) (*Value, error) {
	if head.additionalInformation == indefiniteLength {
		return nil, unsupportedType()
	}
	if depth > decoder.maximumDepth {
		return nil, common.NewError(common.ErrNestingTooDeep)
	}
	if head.argument > uint64(len(decoder.data)) { // Each item takes at least one byte
		return nil, decodingError()
	}
	// The claimed count is only an upper bound until the items are read: nested containers each claiming the rest of
	// the input would otherwise reserve it at every level
	items := make([]*Value, 0, min(head.argument, maximumReservedContainerCapacity))
	for range head.argument {
		item, err := decoder.decodeItem(depth)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return NewArray(items...), nil
}

// mapBuilder gathers the entries of a map being decoded, detecting duplicate keys as each key arrives, in constant
// time per key: entries are appended in arrival order, keys in ascending order (as WA-CBOR writers produce them) are
// checked against the last one only, and from the first key out of order on, a set of the keys seen is used. close
// then sorts the entries once, if they did not all arrive in order.
type mapBuilder struct {
	entries []MapEntry
	// nil while the keys arrive in ascending order
	seenKeys map[string]struct{}
}

// addKey reports whether key is new; it records it.
func (builder *mapBuilder) addKey(key string) bool {
	if builder.seenKeys == nil {
		count := len(builder.entries)
		if count == 0 || key > builder.entries[count-1].Key {
			return true
		}
		builder.seenKeys = make(map[string]struct{}, 2*count)
		for _, entry := range builder.entries {
			builder.seenKeys[entry.Key] = struct{}{}
		}
	}
	if _, seen := builder.seenKeys[key]; seen {
		return false
	}
	builder.seenKeys[key] = struct{}{}
	return true
}

func (builder *mapBuilder) close() *Map {
	if builder.seenKeys != nil {
		sort.Slice(builder.entries, func(i, j int) bool { return builder.entries[i].Key < builder.entries[j].Key })
	}
	return &Map{entries: builder.entries}
}

func (decoder *cborDecoder) decodeMapEntry(builder *mapBuilder, depth int) error {
	keyHead, err := decoder.peekHead()
	if err != nil {
		return err
	}
	if keyHead.majorType != majorText {
		return decodingError() // Map key is not a text string
	}
	keyHead, _ = decoder.readHead()
	keyContent, err := decoder.readStringContent(keyHead)
	if err != nil {
		return err
	}
	key := string(keyContent)
	if !builder.addKey(key) {
		return decodingError() // Duplicate map key
	}
	value, err := decoder.decodeItem(depth)
	if err != nil {
		return err
	}
	builder.entries = append(builder.entries, MapEntry{Key: key, Value: value})
	return nil
}

func (decoder *cborDecoder) decodeMap(head cborHead, depth int) (*Value, error) {
	if head.additionalInformation == indefiniteLength {
		return nil, unsupportedType()
	}
	if depth > decoder.maximumDepth {
		return nil, common.NewError(common.ErrNestingTooDeep)
	}
	if head.argument > uint64(len(decoder.data)/2) { // Each entry takes at least two bytes
		return nil, decodingError()
	}
	builder := &mapBuilder{entries: make([]MapEntry, 0, min(head.argument, maximumReservedContainerCapacity))}
	for range head.argument {
		if err := decoder.decodeMapEntry(builder, depth); err != nil {
			return nil, err
		}
	}
	m := builder.close()
	if IsExtendedJSONKeywordMap(m) {
		return nil, decodingError() // Extended JSON keyword map
	}
	return NewMapValue(m), nil
}

func (decoder *cborDecoder) decodeTaggedItem(head cborHead) (*Value, error) {
	switch head.argument {
	case datetimeTextTag, positiveBignumTag, negativeBignumTag, decimalFractionTag:
		return nil, unsupportedType() // Valid WA-CBOR tags, outside the sub-profile
	case uuidTag:
		contentHead, err := decoder.peekHead()
		if err != nil {
			return nil, err
		}
		if contentHead.majorType != majorBytes {
			return nil, decodingError()
		}
		contentHead, _ = decoder.readHead()
		content, err := decoder.readStringContent(contentHead)
		if err != nil {
			return nil, err
		}
		if len(content) != common.UUIDSize {
			return nil, decodingError()
		}
		return NewUUID(common.UUID(content)), nil
	}
	return nil, decodingError() // Any other tag, 55799 included when not around the top-level item
}

func (decoder *cborDecoder) decodeItem(depth int) (*Value, error) {
	if len(decoder.data) == 0 || decoder.data[0] == breakByte {
		return nil, decodingError() // Truncated, or unexpected break code
	}
	head, err := decoder.readHead()
	if err != nil {
		return nil, err
	}
	if (head.majorType == majorUnsigned || head.majorType == majorNegative || head.majorType == majorTag) &&
		head.additionalInformation == indefiniteLength {
		return nil, decodingError()
	}
	switch head.majorType {
	case majorUnsigned:
		if head.argument > math.MaxInt64 {
			return nil, unsupportedType()
		}
		return NewInteger(int64(head.argument)), nil
	case majorNegative:
		// -1 - argument, which fits when the argument is within int64
		if head.argument > math.MaxInt64 {
			return nil, unsupportedType()
		}
		return NewInteger(-1 - int64(head.argument)), nil
	case majorBytes:
		content, err := decoder.readStringContent(head)
		if err != nil {
			return nil, err
		}
		return NewBytes(append(make([]byte, 0, len(content)), content...)), nil
	case majorText:
		content, err := decoder.readStringContent(head)
		if err != nil {
			return nil, err
		}
		return NewText(string(content)), nil
	case majorArray:
		return decoder.decodeArray(head, depth+1)
	case majorMap:
		return decoder.decodeMap(head, depth+1)
	case majorTag:
		return decoder.decodeTaggedItem(head)
	}
	switch head.additionalInformation {
	case 20:
		return NewBool(false), nil
	case 21:
		return NewBool(true), nil
	case 22:
		return NewNull(), nil
	case 25, 26, 27:
		return nil, unsupportedType() // Floats
	}
	return nil, decodingError() // Other simple values
}

// DecodeWACBORSubprofileDocument decodes a whole document, whose top-level item must be a map or an array, nested
// at most maximumDepth levels. Errors: the decoding error for bytes that are not such a document, the
// unsupported-type error for valid WA-CBOR outside the sub-profile (floats, dates, big numbers...), the
// nesting-too-deep error.
func DecodeWACBORSubprofileDocument(cbor []byte, maximumDepth int) (*Value, error) {
	decoder := &cborDecoder{data: cbor, maximumDepth: maximumDepth}
	head, err := decoder.peekHead()
	if err != nil {
		return nil, err
	}
	if head.majorType == majorTag && head.additionalInformation != indefiniteLength &&
		head.argument == selfDescribedTag {
		return nil, unsupportedType() // Valid around the top-level item, outside the sub-profile
	}
	if head.majorType != majorArray && head.majorType != majorMap {
		return nil, decodingError() // Top-level item is not a map nor an array
	}
	document, err := decoder.decodeItem(0)
	if err != nil {
		return nil, err
	}
	if len(decoder.data) != 0 {
		return nil, decodingError() // Bytes after the top-level item
	}
	return document, nil
}
