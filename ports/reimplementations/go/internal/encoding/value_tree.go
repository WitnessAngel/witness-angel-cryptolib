// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

// Value trees: the data model of cryptoconfs, cryptainers and cryptainer metadata (design D10).
//
// Node types are those of the device profile sub-profile of WA-CBOR: null, booleans, signed 64-bit integers, UTF-8
// text, bytes, UUIDs, arrays and maps with text keys. Maps are kept sorted by key (bytewise UTF-8, which is the code
// point order), as in the C and Rust libraries: validation then reports the same faulty key in every implementation,
// and writers order keys as their format requires without sorting anything.
//
// Byte strings are slices: a tree built around a secret buffer serializes it without copying it (the Rust tree
// needs borrowed views for that), and a deep copy is made with Clone.

import (
	"sort"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// Kind is the type of a Value.
type Kind uint8

// The kinds of values.
const (
	KindNull Kind = iota
	KindBool
	KindInteger
	KindText
	KindBytes
	KindUUID
	KindArray
	KindMap
)

// Value is a node of a value tree; only the field of its kind is meaningful.
type Value struct {
	Kind    Kind
	Bool    bool
	Integer int64
	Text    string
	Bytes   []byte
	UUID    common.UUID
	Items   []*Value
	Map     *Map
}

// NewNull returns the null value.
func NewNull() *Value { return &Value{Kind: KindNull} }

// NewBool returns a boolean.
func NewBool(boolean bool) *Value { return &Value{Kind: KindBool, Bool: boolean} }

// NewInteger returns an integer.
func NewInteger(integer int64) *Value { return &Value{Kind: KindInteger, Integer: integer} }

// NewText returns a text string, which must be valid UTF-8.
func NewText(text string) *Value { return &Value{Kind: KindText, Text: text} }

// NewBytes returns a byte string referencing bytes, without copying them.
func NewBytes(bytes []byte) *Value { return &Value{Kind: KindBytes, Bytes: bytes} }

// NewUUID returns a UUID.
func NewUUID(uuid common.UUID) *Value { return &Value{Kind: KindUUID, UUID: uuid} }

// NewArray returns an array of the given items.
func NewArray(items ...*Value) *Value {
	if items == nil {
		items = []*Value{}
	}
	return &Value{Kind: KindArray, Items: items}
}

// NewMapValue returns a map node.
func NewMapValue(m *Map) *Value { return &Value{Kind: KindMap, Map: m} }

// NewEmptyMapValue returns an empty map node.
func NewEmptyMapValue() *Value { return NewMapValue(&Map{}) }

// IsNull tells whether the value is null.
func (value *Value) IsNull() bool { return value.Kind == KindNull }

// Get returns the value of key when the value is a map having it, or nil.
func (value *Value) Get(key string) *Value {
	if value == nil || value.Kind != KindMap {
		return nil
	}
	return value.Map.Get(key)
}

// TextOf returns the text of a text value.
func (value *Value) TextOf() (string, bool) {
	if value == nil || value.Kind != KindText {
		return "", false
	}
	return value.Text, true
}

// Clone returns a deep copy of the tree, sharing nothing with it.
func (value *Value) Clone() *Value {
	if value == nil {
		return nil
	}
	copied := *value
	switch value.Kind {
	case KindBytes:
		copied.Bytes = append(make([]byte, 0, len(value.Bytes)), value.Bytes...)
	case KindArray:
		copied.Items = make([]*Value, len(value.Items))
		for index, item := range value.Items {
			copied.Items[index] = item.Clone()
		}
	case KindMap:
		copied.Map = value.Map.Clone()
	}
	return &copied
}

// Equal tells whether two trees are equal.
func (value *Value) Equal(other *Value) bool {
	if value == nil || other == nil {
		return value == other
	}
	if value.Kind != other.Kind {
		return false
	}
	switch value.Kind {
	case KindNull:
		return true
	case KindBool:
		return value.Bool == other.Bool
	case KindInteger:
		return value.Integer == other.Integer
	case KindText:
		return value.Text == other.Text
	case KindBytes:
		return string(value.Bytes) == string(other.Bytes)
	case KindUUID:
		return value.UUID == other.UUID
	case KindArray:
		if len(value.Items) != len(other.Items) {
			return false
		}
		for index := range value.Items {
			if !value.Items[index].Equal(other.Items[index]) {
				return false
			}
		}
		return true
	case KindMap:
		if value.Map.Len() != other.Map.Len() {
			return false
		}
		for index, entry := range value.Map.entries {
			otherEntry := other.Map.entries[index]
			if entry.Key != otherEntry.Key || !entry.Value.Equal(otherEntry.Value) {
				return false
			}
		}
		return true
	}
	return false
}

// MapEntry is a key and its value.
type MapEntry struct {
	Key   string
	Value *Value
}

// Map is a map with text keys, without duplicates, kept sorted by key (bytewise UTF-8).
type Map struct {
	entries []MapEntry
}

// Len returns the number of entries.
func (m *Map) Len() int {
	if m == nil {
		return 0
	}
	return len(m.entries)
}

func (m *Map) search(key string) (int, bool) {
	index := sort.Search(len(m.entries), func(index int) bool { return m.entries[index].Key >= key })
	return index, index < len(m.entries) && m.entries[index].Key == key
}

// Has tells whether key is present.
func (m *Map) Has(key string) bool {
	if m == nil {
		return false
	}
	_, found := m.search(key)
	return found
}

// Get returns the value of key, or nil.
func (m *Map) Get(key string) *Value {
	if m == nil {
		return nil
	}
	index, found := m.search(key)
	if !found {
		return nil
	}
	return m.entries[index].Value
}

// Insert adds the entry key -> value; it returns false, leaving the map unchanged, when key is already present.
func (m *Map) Insert(key string, value *Value) bool {
	index, found := m.search(key)
	if found {
		return false
	}
	m.entries = append(m.entries, MapEntry{})
	copy(m.entries[index+1:], m.entries[index:])
	m.entries[index] = MapEntry{Key: key, Value: value}
	return true
}

// Set adds the entry key -> value, or replaces the value of key.
func (m *Map) Set(key string, value *Value) {
	index, found := m.search(key)
	if found {
		m.entries[index].Value = value
		return
	}
	m.Insert(key, value)
}

// Remove removes the entry of key, returning its value, or nil.
func (m *Map) Remove(key string) *Value {
	index, found := m.search(key)
	if !found {
		return nil
	}
	value := m.entries[index].Value
	m.entries = append(m.entries[:index], m.entries[index+1:]...)
	return value
}

// Entries returns the entries in key order; the slice must not be modified.
func (m *Map) Entries() []MapEntry {
	if m == nil {
		return nil
	}
	return m.entries
}

// Clone returns a deep copy of the map.
func (m *Map) Clone() *Map {
	copied := &Map{entries: make([]MapEntry, len(m.entries))}
	for index, entry := range m.entries {
		copied.entries[index] = MapEntry{Key: entry.Key, Value: entry.Value.Clone()}
	}
	return copied
}

// NewMap returns a map from key and value pairs; it panics on a duplicate key (for literal maps of the library).
func NewMap(pairs ...MapEntry) *Map {
	m := &Map{}
	for _, pair := range pairs {
		if !m.Insert(pair.Key, pair.Value) {
			panic("encoding.NewMap: duplicate key " + pair.Key)
		}
	}
	return m
}
