// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !goexperiment.runtimesecret

package core

// Without GOEXPERIMENT=runtimesecret, the functions run directly (design D13).

// secretErasureEnabled tells whether runWithSecretErasure uses secret.Do.
const secretErasureEnabled = false

func runWithSecretErasure(f func()) {
	f()
}
