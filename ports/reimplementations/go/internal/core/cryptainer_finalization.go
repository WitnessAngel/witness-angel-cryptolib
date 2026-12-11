// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Sections 7.1, 8 and 9.2 of the encryptor specification. The signature lists are empty (or the plaintext one
// absent), so inject_digests_and_signatures() has nothing to inject: no digest is computed nor stored.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// addAuthenticationData is step 3: it stores the payload MACs of each payload cipher layer (cipherAlgos and tags in
// layer order), the inline ciphertext if any (nil for an offloaded cryptainer), and marks the cryptainer FINISHED.
func addAuthenticationData(cryptainer *encoding.Value, cipherAlgos []primitives.SymmetricCipherAlgo,
	tags []*[primitives.AEADTagSize]byte, inlineCiphertext []byte, isInline bool) error {
	payloadLayers := cryptainer.Get("payload_cipher_layers")
	if !isMap(cryptainer) || !isArray(payloadLayers) || len(cipherAlgos) != len(payloadLayers.Items) ||
		len(tags) != len(payloadLayers.Items) {
		return common.NewError(common.ErrInternalError)
	}
	for layerIndex, payloadLayer := range payloadLayers.Items {
		// assert layer["payload_macs"] is null
		if payloadMACs := payloadLayer.Get("payload_macs"); payloadMACs == nil || !payloadMACs.IsNull() {
			return common.NewError(common.ErrInternalError)
		}
		payloadMACs, err := primitives.BuildPayloadMACs(cipherAlgos[layerIndex], tags[layerIndex])
		if err != nil {
			return err
		}
		payloadLayer.Map.Set("payload_macs", payloadMACs)
	}
	root := cryptainer.Map
	if isInline {
		if inlineCiphertext == nil {
			inlineCiphertext = []byte{}
		}
		root.Set("payload_ciphertext_struct", encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "ciphertext_location", Value: encoding.NewText(ciphertextLocationInlineName)},
			encoding.MapEntry{Key: "ciphertext_value", Value: encoding.NewBytes(inlineCiphertext)},
		)))
	}
	root.Set("cryptainer_state", encoding.NewText(cryptainerStateFinished))
	return nil
}
