// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

// The public constants are written as literals, so that go doc shows their values: they must equal the internal
// ones that the library uses.

import (
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/core"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
)

func TestPublicConstantsEqualTheInternalOnes(t *testing.T) {
	if DeviceProfileFormat != core.DeviceProfileFormat ||
		DefaultPayloadProcessingSliceSize != core.DefaultPayloadProcessingSliceSize ||
		OffloadedPayloadSuffix != encoding.OffloadedPayloadSuffix ||
		MaxMetadataNodeCount != encoding.MaxMetadataNodeCount ||
		MaxSharedSecretShardCount != common.MaxSharedSecretShardCount ||
		FlightboxFileSuffix != core.FlightboxFileSuffix || TemporaryFileSuffix != core.TemporaryFileSuffix ||
		core.FlightboxFileSuffix != hosttools.FlightboxFileSuffix || core.TemporaryFileSuffix != hosttools.TemporaryFileSuffix {
		t.Fatal("a public constant differs from the internal one")
	}
}
