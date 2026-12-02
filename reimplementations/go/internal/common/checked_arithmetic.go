// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package common

// Overflow-checked arithmetic on the non-negative int sizes of buffers, so that a size computed from lengths of the
// caller or of the profile never wraps on 32-bit platforms (where int is 32 bits) before being allocated.

import "math"

// CheckedAdd returns a + b, or false when a or b is negative or the sum exceeds math.MaxInt.
func CheckedAdd(a, b int) (int, bool) {
	if a < 0 || b < 0 || a > math.MaxInt-b {
		return 0, false
	}
	return a + b, true
}

// CheckedMul returns a * b, or false when a or b is negative or the product exceeds math.MaxInt.
func CheckedMul(a, b int) (int, bool) {
	if a < 0 || b < 0 || (a != 0 && b > math.MaxInt/a) {
		return 0, false
	}
	return a * b, true
}
