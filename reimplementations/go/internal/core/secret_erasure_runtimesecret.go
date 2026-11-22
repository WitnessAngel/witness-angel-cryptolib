// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build goexperiment.runtimesecret

package core

// Design D13: with GOEXPERIMENT=runtimesecret, step 1 and the finalization run inside secret.Do, which erases the
// registers and stack they used and, once unreachable, their heap allocations (on linux/amd64 and linux/arm64; it
// calls the function directly elsewhere).

import "runtime/secret"

// secretErasureEnabled tells whether runWithSecretErasure uses secret.Do.
const secretErasureEnabled = true

func runWithSecretErasure(f func()) {
	secret.Do(f)
}
