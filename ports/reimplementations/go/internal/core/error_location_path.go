// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Location of a fault inside a device profile, for error reports: map keys joined with dots, array indices in
// brackets, as in cryptoconf.payload_cipher_layers[0].key_cipher_layers[1].key_cipher_algo. Keys are escaped as
// the C library escapes them, a location being printable ASCII without spaces.
//
// Validation functions push a component before descending and pop it when the subtree is valid: when one fails, the
// path is left pointing at the fault. They return the kind of the fault, or ok.

import (
	"strconv"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// ok is the result of a validation step that passed.
const ok common.ErrorKind = 0

type errorLocationPath struct {
	text []byte
}

// pushKey appends a map key, escaped as common.AppendEscapedLocationKey says (the keys of the profile grammar are
// written as they are), and returns the previous length of the path, for pop.
func (path *errorLocationPath) pushKey(key string) int {
	previousLength := len(path.text)
	if previousLength > 0 {
		path.text = append(path.text, '.')
	}
	path.text = common.AppendEscapedLocationKey(path.text, key)
	return previousLength
}

// pushIndex appends an array index, and returns the previous length of the path, for pop.
func (path *errorLocationPath) pushIndex(index int) int {
	previousLength := len(path.text)
	path.text = append(path.text, '[')
	path.text = strconv.AppendInt(path.text, int64(index), 10)
	path.text = append(path.text, ']')
	return previousLength
}

// pop goes back to a length returned by a push.
func (path *errorLocationPath) pop(previousLength int) {
	path.text = path.text[:previousLength]
}

// failAtKey returns kind, the path pointing at key.
func (path *errorLocationPath) failAtKey(key string, kind common.ErrorKind) common.ErrorKind {
	path.pushKey(key)
	return kind
}

// String returns the path.
func (path *errorLocationPath) String() string {
	return string(path.text)
}

// toError returns the error of kind at this location.
func (path *errorLocationPath) toError(kind common.ErrorKind) error {
	return common.NewErrorAt(kind, path.String())
}
