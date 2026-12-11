// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

import "github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"

// UUID0TimePrefixSize is the size of the time prefix of a UUID0.
const UUID0TimePrefixSize = 6

// GenerateUUID0 returns a new UUID0 (spec section 3.2): the clock hook is read first, its value in 1/10000 second
// written as the big-endian uint64 without its 2 most significant bytes (zero without a clock), then 10 bytes are
// drawn from the random hook.
func GenerateUUID0(hooks common.PlatformHooks) (common.UUID, error) {
	var uuid common.UUID
	unixTime, ok := hooks.UnixTimeInTenThousandthsOfSecond()
	if !ok {
		unixTime = 0
	}
	for index := 0; index < UUID0TimePrefixSize; index++ {
		uuid[index] = byte(unixTime >> (8 * (UUID0TimePrefixSize - 1 - index)))
	}
	if err := FillRandomBytes(hooks, uuid[UUID0TimePrefixSize:]); err != nil {
		return common.UUID{}, err
	}
	return uuid, nil
}
