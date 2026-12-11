// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

import "github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"

// The keys of the single-key maps that Extended JSON reserves.
var extendedJSONKeywords = [...]string{
	"$binary", "$uuid", "$date", "$numberInt", "$numberLong", "$numberDouble", "$numberDecimal", "$undefined",
}

// IsExtendedJSONKeyword tells whether key is an Extended JSON keyword.
func IsExtendedJSONKeyword(key string) bool {
	for _, keyword := range extendedJSONKeywords {
		if key == keyword {
			return true
		}
	}
	return false
}

// IsExtendedJSONKeywordMap tells whether m is a single-key map whose key is an Extended JSON keyword.
func IsExtendedJSONKeywordMap(m *Map) bool {
	return m.Len() == 1 && IsExtendedJSONKeyword(m.entries[0].Key)
}

func checkNode(node *Value, depth, maximumDepth int) error {
	switch node.Kind {
	case KindArray:
		if depth >= maximumDepth {
			return common.NewError(common.ErrNestingTooDeep)
		}
		for _, item := range node.Items {
			if err := checkNode(item, depth+1, maximumDepth); err != nil {
				return err
			}
		}
	case KindMap:
		if depth >= maximumDepth {
			return common.NewError(common.ErrNestingTooDeep)
		}
		if IsExtendedJSONKeywordMap(node.Map) {
			return common.NewError(common.ErrInvalidProfile)
		}
		for _, entry := range node.Map.Entries() {
			if err := checkNode(entry.Value, depth+1, maximumDepth); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckDocumentTreeConstraints checks tree: the nesting-too-deep error when arrays and maps are nested more than
// maximumDepth levels (a tree that is one flat map has depth 1), the invalid-profile error for a single-key map
// whose key is an Extended JSON keyword.
func CheckDocumentTreeConstraints(tree *Value, maximumDepth int) error {
	return checkNode(tree, 0, maximumDepth)
}
