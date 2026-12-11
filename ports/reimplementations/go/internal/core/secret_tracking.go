// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Design D13: the core wipes every secret it creates (symkeys, Shamir shards and the secret buffers of their
// serializations) once used, on success and error paths alike. trackSecret receives each of them at creation, so
// that the white-box tests can check afterwards that they were all wiped; it does nothing otherwise, and is only
// replaced by tests that are not run in parallel.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

var trackSecret = func(secret any) {}

func trackedSymkey(symkey *primitives.Symkey, err error) (*primitives.Symkey, error) {
	if symkey != nil {
		trackSecret(symkey)
	}
	return symkey, err
}

func trackedSecretBuffer(buffer *encoding.SecretBuffer) *encoding.SecretBuffer {
	trackSecret(buffer)
	return buffer
}
