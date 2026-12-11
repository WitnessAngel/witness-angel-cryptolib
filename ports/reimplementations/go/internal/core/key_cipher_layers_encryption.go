// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Sections 6.2 to 6.5 of the encryptor specification (Python: _flightbox.py, _encrypt_key_through_multiple_layers,
// _encrypt_key_through_single_layer and _encrypt_key_with_asymmetric_cipher). The cryptoconf was validated at profile
// load: layers are well-formed, and every asymmetric layer resolves to a public key.

import (
	"bytes"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// keyCiphertextFormatCBOR is the value of key_ciphertext_format in CBOR cryptainers; an absent field means "json"
// (section 2).
const keyCiphertextFormatCBOR = "cbor"

// keyCipherContext is what the encryption of keys needs, all along a cryptainer creation.
type keyCipherContext struct {
	hooks         common.PlatformHooks
	deviceProfile *DeviceProfile
	format        common.DocumentFormat
	// The metadata copy of the cryptainer, which goes into every key struct
	cryptainerMetadata *encoding.Value
}

// serializeShard returns S_F((index, shard_bytes)), a two-item array; indices start at 1.
func serializeShard(format common.DocumentFormat, shardIndex int, shard []byte) *encoding.SecretBuffer {
	return trackedSecretBuffer(encoding.SerializeToSecretBuffer(encoding.NewArray(
		encoding.NewInteger(int64(shardIndex)+1), encoding.NewBytes(shard)), format))
}

// SerializeShard returns S_F of the shard of 0-based index shardIndex, as key cipher layers encrypt it, for the
// test driver.
func SerializeShard(format common.DocumentFormat, shardIndex int, shard []byte) *encoding.SecretBuffer {
	return serializeShard(format, shardIndex, shard)
}

// storeKeyCiphertext stores the ciphertext of the key of a layer in it, with its format when it is not the default
// one.
func storeKeyCiphertext(format common.DocumentFormat, layer *encoding.Value, keyCiphertext []byte) error {
	if !isMap(layer) || !layer.Map.Insert("key_ciphertext", encoding.NewBytes(bytes.Clone(keyCiphertext))) {
		return common.NewError(common.ErrInternalError)
	}
	if format == common.FormatCBOR && !layer.Map.Insert("key_ciphertext_format",
		encoding.NewText(keyCiphertextFormatCBOR)) {
		return common.NewError(common.ErrInternalError)
	}
	return nil
}

// encryptKey is section 6.2: keyBytes go through the key_cipher_layers of layerOwner (a payload cipher layer, a
// symmetric key cipher layer or a shard conf), chained: the k-th layer encrypts S_F of the cipherdict of the
// (k-1)-th one, and the result is S_F of the last cipherdict. Symmetric layers of the chain receive their own key
// ciphertext in place.
func (context *keyCipherContext) encryptKey(layerOwner *encoding.Value, keyBytes []byte) (*encoding.SecretBuffer,
	error) {
	keyCipherLayers := layerOwner.Get("key_cipher_layers")
	if !isArray(keyCipherLayers) {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	var keyCiphertext *encoding.SecretBuffer
	for _, layer := range keyCipherLayers.Items {
		currentBytes := keyBytes
		if keyCiphertext != nil {
			currentBytes = keyCiphertext.Bytes()
		}
		keyCipherdict, err := context.encryptKeyThroughSingleLayer(layer, currentBytes)
		keyCiphertext.Wipe()
		if err != nil {
			return nil, err
		}
		keyCiphertext = trackedSecretBuffer(encoding.SerializeToSecretBuffer(keyCipherdict, context.format))
	}
	// Section 5.2: the core checks again that there is a layer
	if keyCiphertext == nil {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	// Safety net of the reference: the output differs from the input
	if bytes.Equal(keyCiphertext.Bytes(), keyBytes) {
		keyCiphertext.Wipe()
		return nil, common.NewError(common.ErrInternalError)
	}
	return keyCiphertext, nil
}

// encryptKeyThroughSingleLayer is section 6.3: the cipherdict of keyBytes under one layer.
func (context *keyCipherContext) encryptKeyThroughSingleLayer(layer *encoding.Value,
	keyBytes []byte) (*encoding.Value, error) {
	algoName, found := textOf(layer.Get("key_cipher_algo"))
	if !found {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	layerKind, symmetricAlgo, _ := keyCipherLayerKindOf(algoName)
	switch layerKind {
	case sharedSecretLayer:
		return context.encryptKeyWithSharedSecret(layer, keyBytes)
	case symmetricLayer:
		return context.encryptKeyWithSymmetricSubKey(layer, symmetricAlgo, keyBytes)
	case asymmetricLayer:
		// Section 6.5: the key struct {"key_bytes", "cryptainer_metadata"}, serialized with S_F, then wrapped
		publicKey, kind := context.deviceProfile.findLayerPublicKey(layer)
		if kind != ok {
			return nil, common.NewError(kind)
		}
		return primitives.AsymmetricWrapKeyStruct(context.hooks, publicKey, context.format, keyBytes,
			context.cryptainerMetadata)
	}
	return nil, common.NewError(common.ErrUnsupportedAlgorithm)
}

// encryptKeyWithSharedSecret is section 6.4, shared secret: the key is split into shards, the i-th one going through
// the i-th shard conf, recursively, with the same document format.
func (context *keyCipherContext) encryptKeyWithSharedSecret(layer *encoding.Value,
	keyBytes []byte) (*encoding.Value, error) {
	shardConfs := layer.Get("key_shared_secret_shards")
	threshold := layer.Get("key_shared_secret_threshold")
	// Section 5.2: the core checks the threshold and the shard count (section 3.7) again
	if !isArray(shardConfs) || len(shardConfs.Items) > common.MaxSharedSecretShardCount || threshold == nil || threshold.Kind != encoding.KindInteger || threshold.Integer < 1 ||
		threshold.Integer > int64(len(shardConfs.Items)) {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	shards, err := primitives.ShamirSplitSecretIntoShards(context.hooks, keyBytes, len(shardConfs.Items),
		int(threshold.Integer))
	if err != nil {
		return nil, err
	}
	trackSecret(shards)
	defer shards.Wipe()
	shardCiphertexts := make([]*encoding.Value, 0, len(shardConfs.Items))
	for shardIndex, shardConf := range shardConfs.Items {
		serializedShard := serializeShard(context.format, shardIndex, shards.Shard(shardIndex))
		shardCiphertext, err := context.encryptKey(shardConf, serializedShard.Bytes())
		serializedShard.Wipe()
		if err != nil {
			return nil, err
		}
		shardCiphertexts = append(shardCiphertexts, encoding.NewBytes(bytes.Clone(shardCiphertext.Bytes())))
		shardCiphertext.Wipe()
	}
	return encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "shard_ciphertexts", Value: encoding.NewArray(shardCiphertexts...)},
	)), nil
}

// encryptKeyWithSymmetricSubKey is section 6.4, symmetric sub-key: a new symkey encrypts the key, and is itself
// protected by the layer's own key cipher layers, its ciphertext being stored in the layer.
func (context *keyCipherContext) encryptKeyWithSymmetricSubKey(layer *encoding.Value,
	cipherAlgo primitives.SymmetricCipherAlgo, keyBytes []byte) (*encoding.Value, error) {
	subSymkey, err := trackedSymkey(primitives.GenerateSymkey(context.hooks, cipherAlgo))
	if err != nil {
		return nil, err
	}
	defer subSymkey.Wipe()
	serializedSubSymkey := trackedSecretBuffer(subSymkey.Serialize(context.format))
	subKeyCiphertext, err := context.encryptKey(layer, serializedSubSymkey.Bytes())
	serializedSubSymkey.Wipe()
	if err != nil {
		return nil, err
	}
	err = storeKeyCiphertext(context.format, layer, subKeyCiphertext.Bytes())
	subKeyCiphertext.Wipe()
	if err != nil {
		return nil, err
	}
	return primitives.SymmetricEncryptToCipherdict(subSymkey, keyBytes)
}
