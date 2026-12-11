// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Section 6.1 of the encryptor specification (Python: _flightbox.py, generate_cryptainer_base_and_secrets and
// _encrypt_payload_symkey). Random draws follow the reference order: the cryptainer uid, then for each payload layer
// its symkey and its key cipher chain. The root keychain uid is mandatory in device profiles, so no second UUID0 is
// ever drawn for it.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

const (
	cryptainerFormat                = "cryptainer_1.0"
	cryptainerStateStarted          = "STARTED"
	cryptainerStateFinished         = "FINISHED"
	ciphertextLocationInlineName    = "inline"
	ciphertextLocationOffloadedName = "offloaded"
)

// cryptainerBase is the cryptainer tree in its STARTED state, and the symkeys of its payload cipher layers, in layer
// order.
type cryptainerBase struct {
	cryptainer     *encoding.Value
	payloadSymkeys []*primitives.Symkey
}

func (base *cryptainerBase) wipe() {
	for _, symkey := range base.payloadSymkeys {
		symkey.Wipe()
	}
}

// renameLegacyPayloadSignatures is the legacy naming of old cryptoconfs: payload_signatures becomes
// payload_ciphertext_signatures (the validation allows only one of both names, so the new name never has precedence
// to apply here).
func renameLegacyPayloadSignatures(payloadLayer *encoding.Map) {
	if legacyPayloadSignatures := payloadLayer.Remove("payload_signatures"); legacyPayloadSignatures != nil &&
		!payloadLayer.Has("payload_ciphertext_signatures") {
		payloadLayer.Set("payload_ciphertext_signatures", legacyPayloadSignatures)
	}
}

func (context *keyCipherContext) preparePayloadCipherLayer(payloadLayer *encoding.Value) (*primitives.Symkey,
	error) {
	algoName, _ := textOf(payloadLayer.Get("payload_cipher_algo"))
	cipherAlgo, found := primitives.SymmetricCipherAlgoFromName(algoName)
	if !found || !isMap(payloadLayer) {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	renameLegacyPayloadSignatures(payloadLayer.Map)
	payloadLayer.Map.Set("payload_macs", encoding.NewNull()) // Filled at step 3
	payloadSymkey, err := trackedSymkey(primitives.GenerateSymkey(context.hooks, cipherAlgo))
	if err != nil {
		return nil, err
	}
	serializedSymkey := trackedSecretBuffer(payloadSymkey.Serialize(context.format))
	keyCiphertext, err := context.encryptKey(payloadLayer, serializedSymkey.Bytes())
	serializedSymkey.Wipe()
	if err != nil {
		payloadSymkey.Wipe()
		return nil, err
	}
	err = storeKeyCiphertext(context.format, payloadLayer, keyCiphertext.Bytes())
	keyCiphertext.Wipe()
	if err != nil {
		payloadSymkey.Wipe()
		return nil, err
	}
	return payloadSymkey, nil
}

// generateCryptainerBase is step 1: a copy of the cryptoconf of the profile, completed into a cryptainer whose
// payload symkeys are generated and encrypted through their key cipher layers. cryptainerMetadata, a map or nil, is
// owned by the cryptainer from then on.
func generateCryptainerBase(hooks common.PlatformHooks, deviceProfile *DeviceProfile,
	cryptainerMetadata *encoding.Value, format common.DocumentFormat, isOffloaded bool) (*cryptainerBase, error) {
	cryptainerUID, err := primitives.GenerateUUID0(hooks) // ALWAYS UNIQUE, drawn first
	if err != nil {
		return nil, err
	}
	cryptainer := deviceProfile.Cryptoconf().Clone()
	context := &keyCipherContext{
		hooks:              hooks,
		deviceProfile:      deviceProfile,
		format:             format,
		cryptainerMetadata: cryptainerMetadata,
	}
	payloadLayers := cryptainer.Get("payload_cipher_layers")
	if !isArray(payloadLayers) || len(payloadLayers.Items) == 0 {
		return nil, common.NewError(common.ErrInvalidProfile) // Rejected at profile load already
	}
	base := &cryptainerBase{cryptainer: cryptainer,
		payloadSymkeys: make([]*primitives.Symkey, 0, len(payloadLayers.Items))}
	for _, payloadLayer := range payloadLayers.Items {
		payloadSymkey, err := context.preparePayloadCipherLayer(payloadLayer)
		if err != nil {
			base.wipe()
			return nil, err
		}
		base.payloadSymkeys = append(base.payloadSymkeys, payloadSymkey)
	}

	root := cryptainer.Map
	if cryptainerMetadata == nil {
		cryptainerMetadata = encoding.NewNull()
	}
	root.Set("cryptainer_metadata", cryptainerMetadata)
	root.Set("cryptainer_state", encoding.NewText(cryptainerStateStarted))
	root.Set("cryptainer_format", encoding.NewText(cryptainerFormat))
	root.Set("cryptainer_uid", encoding.NewUUID(cryptainerUID))
	root.Set("keychain_uid", encoding.NewUUID(deviceProfile.RootKeychainUID()))
	if isOffloaded {
		// Streaming mode: the offloaded marker right away (section 7.2)
		root.Set("payload_ciphertext_struct", encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "ciphertext_location", Value: encoding.NewText(ciphertextLocationOffloadedName)},
		)))
	} else {
		root.Set("payload_ciphertext_struct", encoding.NewNull())
	}
	return base, nil
}
