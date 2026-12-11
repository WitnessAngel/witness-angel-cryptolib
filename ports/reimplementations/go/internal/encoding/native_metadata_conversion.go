// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Conversion between cryptainer metadata given as native Go values and value trees (design D11). Accepted types:
// nil, bool, every signed and unsigned integer type within the signed 64-bit range, string (valid UTF-8), []byte
// (copied), common.UUID, []any and map[string]any. Anything else gives the unsupported-type error at its location,
// whose keys are escaped as in device profile locations (common.AppendEscapedLocationKey).
// Arrays and maps are nested at most maximumDepth levels, which also stops a self-containing map or slice with the
// nesting-too-deep error. A map or slice referenced several times is converted at each reference, so that the result
// is a tree: the conversion counts the nodes it creates and stops beyond MaxMetadataNodeCount with the out-of-memory
// error, which keeps its time and memory linear in the size of the result, at most that count (a slice holding
// twice the same slice, nested 40 times, would otherwise give 2^40 nodes). A nil map[string]any or []any becomes an
// empty map or array, and a nil []byte an empty byte string.

import (
	"math"
	"sort"
	"strconv"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// MaxMetadataNodeCount is the largest number of nodes (scalars, arrays and maps) of converted metadata.
const MaxMetadataNodeCount = 1 << 20

type nativeConversion struct {
	maximumDepth int
	path         []byte
	nodeCount    int
}

func (conversion *nativeConversion) failure(kind common.ErrorKind) error {
	return common.NewErrorAt(kind, string(conversion.path))
}

func (conversion *nativeConversion) convert(native any, depth int) (*Value, error) {
	conversion.nodeCount++
	if conversion.nodeCount > MaxMetadataNodeCount {
		return nil, conversion.failure(common.ErrOutOfMemory)
	}
	switch typed := native.(type) {
	case nil:
		return NewNull(), nil
	case bool:
		return NewBool(typed), nil
	case int:
		return NewInteger(int64(typed)), nil
	case int8:
		return NewInteger(int64(typed)), nil
	case int16:
		return NewInteger(int64(typed)), nil
	case int32:
		return NewInteger(int64(typed)), nil
	case int64:
		return NewInteger(typed), nil
	case uint, uint8, uint16, uint32, uint64:
		var unsigned uint64
		switch value := typed.(type) {
		case uint:
			unsigned = uint64(value)
		case uint8:
			unsigned = uint64(value)
		case uint16:
			unsigned = uint64(value)
		case uint32:
			unsigned = uint64(value)
		case uint64:
			unsigned = value
		}
		if unsigned > math.MaxInt64 {
			return nil, conversion.failure(common.ErrUnsupportedType)
		}
		return NewInteger(int64(unsigned)), nil
	case string:
		if !validUTF8(typed) {
			return nil, conversion.failure(common.ErrInvalidProfile)
		}
		return NewText(typed), nil
	case []byte:
		return NewBytes(append(make([]byte, 0, len(typed)), typed...)), nil
	case common.UUID:
		return NewUUID(typed), nil
	case []any:
		if depth >= conversion.maximumDepth {
			return nil, conversion.failure(common.ErrNestingTooDeep)
		}
		items := make([]*Value, len(typed))
		pathLength := len(conversion.path)
		for index, item := range typed {
			conversion.path = append(conversion.path, '[')
			conversion.path = strconv.AppendInt(conversion.path, int64(index), 10)
			conversion.path = append(conversion.path, ']')
			converted, err := conversion.convert(item, depth+1)
			if err != nil {
				return nil, err
			}
			items[index] = converted
			conversion.path = conversion.path[:pathLength]
		}
		return NewArray(items...), nil
	case map[string]any:
		if depth >= conversion.maximumDepth {
			return nil, conversion.failure(common.ErrNestingTooDeep)
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys) // Bytewise, the order of the value tree: the first faulty key is reported
		if len(keys) == 1 && IsExtendedJSONKeyword(keys[0]) {
			return nil, conversion.failure(common.ErrInvalidProfile)
		}
		m := &Map{entries: make([]MapEntry, 0, len(keys))}
		pathLength := len(conversion.path)
		for _, key := range keys {
			if pathLength > 0 {
				conversion.path = append(conversion.path, '.')
			}
			conversion.path = common.AppendEscapedLocationKey(conversion.path, key)
			if !validUTF8(key) {
				return nil, conversion.failure(common.ErrInvalidProfile)
			}
			converted, err := conversion.convert(typed[key], depth+1)
			if err != nil {
				return nil, err
			}
			m.entries = append(m.entries, MapEntry{Key: key, Value: converted})
			conversion.path = conversion.path[:pathLength]
		}
		return NewMapValue(m), nil
	}
	return nil, conversion.failure(common.ErrUnsupportedType)
}

// ConvertNativeMetadata converts native metadata into a value tree that shares nothing with it, nested at most
// maximumDepth levels and of at most MaxMetadataNodeCount nodes.
func ConvertNativeMetadata(native any, maximumDepth int) (*Value, error) {
	conversion := &nativeConversion{maximumDepth: maximumDepth}
	return conversion.convert(native, 0)
}

// ToNative converts a value tree into native Go values: nil, bool, int64, string, []byte, common.UUID, []any and
// map[string]any, sharing nothing with the tree.
func ToNative(value *Value) any {
	switch value.Kind {
	case KindBool:
		return value.Bool
	case KindInteger:
		return value.Integer
	case KindText:
		return value.Text
	case KindBytes:
		return append(make([]byte, 0, len(value.Bytes)), value.Bytes...)
	case KindUUID:
		return value.UUID
	case KindArray:
		items := make([]any, len(value.Items))
		for index, item := range value.Items {
			items[index] = ToNative(item)
		}
		return items
	case KindMap:
		m := make(map[string]any, value.Map.Len())
		for _, entry := range value.Map.Entries() {
			m[entry.Key] = ToNative(entry.Value)
		}
		return m
	}
	return nil
}
