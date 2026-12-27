// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !race

package testsupport

// RaceEnabled tells whether the race detector is on, which slows the code down too unevenly for the timing tests.
const RaceEnabled = false
