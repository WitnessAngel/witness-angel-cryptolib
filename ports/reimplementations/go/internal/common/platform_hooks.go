// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

import (
	"crypto/rand"
	"time"
)

// PlatformHooks provide the randomness and the clock of an encryptor; they are only called while it is created.
type PlatformHooks interface {
	// FillRandom fills p with bytes from a cryptographically secure random generator, or returns an error, which
	// aborts the creation with the randomness error. It is never called with an empty p. A draw of 16 bytes or
	// more that comes back all zero (as from a hook returning nil without writing) is refused with the randomness
	// error too.
	FillRandom(p []byte) error
	// UnixTimeInTenThousandthsOfSecond returns the Unix time in units of 1/10000 second, and true, or false when
	// no clock is available (UUID0 time prefixes are then zero).
	UnixTimeInTenThousandthsOfSecond() (uint64, bool)
}

// SystemHooks are the default platform hooks: crypto/rand and the system clock. crypto/rand.Read never returns an
// error: the Go runtime terminates the program if the operating system's generator fails, so these hooks cannot
// report a randomness failure.
type SystemHooks struct{}

// FillRandom reads p from crypto/rand.
func (SystemHooks) FillRandom(p []byte) error {
	_, err := rand.Read(p)
	return err
}

// UnixTimeInTenThousandthsOfSecond reads the system clock; it reports no clock before 1970.
func (SystemHooks) UnixTimeInTenThousandthsOfSecond() (uint64, bool) {
	now := time.Now()
	seconds := now.Unix()
	if seconds < 0 {
		return 0, false
	}
	return uint64(seconds)*10000 + uint64(now.Nanosecond())/100000, true
}
