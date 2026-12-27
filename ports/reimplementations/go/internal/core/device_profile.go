// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Device profile loading (device profile specification): decode the WA-CBOR sub-profile, check the root structure
// and format string, validate the cryptoconf and the public key entries, check key constraints, then resolve every
// asymmetric layer to its entry. A loaded profile is immutable, and serves any number of encryptors, concurrently.

import (
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// DeviceProfileFormat is the device_profile_format of the profiles this library loads.
const DeviceProfileFormat = "flightbox_device_profile_1.0"

// keyEntry is an entry of trustee_public_keys, at the same index in the document: its lookup key, and its public
// key, the RSA modulus being precomputed.
type keyEntry struct {
	keychainUID common.UUID
	cipherAlgo  primitives.AsymmetricCipherAlgo
	trustee     *encoding.Value
	publicKey   *primitives.AsymmetricPublicKey
}

// DeviceProfile is a loaded device profile: a validated cryptoconf and the trustee public keys it needs. It is never
// modified once loaded.
type DeviceProfile struct {
	document        *encoding.Value
	cryptoconf      *encoding.Value
	rootKeychainUID common.UUID
	keyEntries      []keyEntry
	limits          common.EncryptorLimits
}

// LoadDeviceProfile loads a device profile from its WA-CBOR bytes. Errors carry the location of the fault in the
// document, as cryptoconf.payload_cipher_layers[0].key_cipher_layers[1].key_cipher_algo; decoding errors have none.
func LoadDeviceProfile(cbor []byte, limits common.EncryptorLimits) (*DeviceProfile, error) {
	document, err := encoding.DecodeWACBORSubprofileDocument(cbor, limits.MaxCBORNestingDepth())
	if err != nil {
		return nil, err
	}
	// The zero limits are the default ones: the profile keeps them explicit
	limits, err = common.NewEncryptorLimits(limits.MaxKeyCipherNestingDepth(), limits.MaxCBORNestingDepth(),
		limits.MaxRSAModulusBits())
	if err != nil {
		return nil, err
	}
	profile := &DeviceProfile{document: document, limits: limits}
	var location errorLocationPath
	if kind := profile.checkDocument(&location); kind != ok {
		return nil, location.toError(kind)
	}
	return profile, nil
}

// Cryptoconf returns the cryptoconf of the profile, which must not be modified.
func (profile *DeviceProfile) Cryptoconf() *encoding.Value {
	return profile.cryptoconf
}

// Limits returns the limits the profile was loaded with, which also apply to the encryptors using it.
func (profile *DeviceProfile) Limits() common.EncryptorLimits {
	return profile.limits
}

// RootKeychainUID returns the root keychain uid of the cryptoconf.
func (profile *DeviceProfile) RootKeychainUID() common.UUID {
	return profile.rootKeychainUID
}

// TrusteePublicKeyCount returns the number of trustee public keys of the profile.
func (profile *DeviceProfile) TrusteePublicKeyCount() int {
	return len(profile.keyEntries)
}

func (profile *DeviceProfile) checkDocument(location *errorLocationPath) common.ErrorKind {
	if kind := checkRootStructure(profile.document, location); kind != ok {
		return kind
	}
	previousLength := location.pushKey("cryptoconf")
	cryptoconf := profile.document.Get("cryptoconf")
	if cryptoconf == nil {
		return common.ErrInvalidProfile
	}
	if kind := validateCryptoconf(cryptoconf, profile.limits, location); kind != ok {
		return kind
	}
	location.pop(previousLength)
	profile.cryptoconf = cryptoconf
	profile.rootKeychainUID = cryptoconf.Get("keychain_uid").UUID // Checked by the cryptoconf validation
	if kind := profile.decodeKeyEntries(location); kind != ok {
		return kind
	}
	return profile.resolveAllLayers(location)
}

func checkRootStructure(document *encoding.Value, location *errorLocationPath) common.ErrorKind {
	if !isMap(document) {
		return common.ErrInvalidProfile
	}
	// The format comes first: another version may have other root keys
	if !textIs(document.Get("device_profile_format"), DeviceProfileFormat) {
		return location.failAtKey("device_profile_format", common.ErrUnsupportedFormat)
	}
	return checkAllowedKeys(document, []string{"device_profile_format", "cryptoconf", "trustee_public_keys"},
		location)
}

// findKeyEntry returns the index of the entry of this trustee identity, keychain uid and algorithm, or -1.
func findKeyEntry(keyEntries []keyEntry, trustee *encoding.Value, keychainUID common.UUID,
	cipherAlgo primitives.AsymmetricCipherAlgo) int {
	for index := range keyEntries {
		entry := &keyEntries[index]
		if entry.cipherAlgo == cipherAlgo && entry.keychainUID == keychainUID &&
			trusteeIdentitiesAreEqual(entry.trustee, trustee) {
			return index
		}
	}
	return -1
}

// leafIdentity is a leaf of a trustee as leavesAreEqual compares it, as a comparable value: absent (the zero value),
// a UUID or a text. A leaf of another kind, never equal to anything for leavesAreEqual, is identified by its address
// (validated trustees have none).
type leafIdentity struct {
	present bool
	kind    encoding.Kind
	uuid    common.UUID
	text    string
	other   *encoding.Value
}

func identityOfLeaf(leaf *encoding.Value) leafIdentity {
	switch {
	case leaf == nil:
		return leafIdentity{}
	case leaf.Kind == encoding.KindUUID:
		return leafIdentity{present: true, kind: encoding.KindUUID, uuid: leaf.UUID}
	case leaf.Kind == encoding.KindText:
		return leafIdentity{present: true, kind: encoding.KindText, text: leaf.Text}
	}
	return leafIdentity{present: true, kind: leaf.Kind, other: leaf}
}

// keyEntryIdentity is what findKeyEntry compares, as a comparable value: the cipher, the keychain uid, and the
// trustee identity of trusteeIdentitiesAreEqual (its type, then its keystore uid for authenticators or its URL for
// JSON-RPC APIs, nothing more for the other types; the keystore owner is a label, not part of it).
type keyEntryIdentity struct {
	cipherAlgo  primitives.AsymmetricCipherAlgo
	keychainUID common.UUID
	trusteeType leafIdentity
	trusteeID   leafIdentity
}

func identityOfKeyEntry(entry *keyEntry) keyEntryIdentity {
	trusteeType := entry.trustee.Get("trustee_type")
	identity := keyEntryIdentity{cipherAlgo: entry.cipherAlgo, keychainUID: entry.keychainUID,
		trusteeType: identityOfLeaf(trusteeType)}
	if textIs(trusteeType, "authenticator") {
		identity.trusteeID = identityOfLeaf(entry.trustee.Get("keystore_uid"))
	} else if textIs(trusteeType, "jsonrpc_api") {
		identity.trusteeID = identityOfLeaf(entry.trustee.Get("jsonrpc_url"))
	}
	return identity
}

// decodeKeyEntries decodes every entry and checks their uniqueness, then their key constraints. The uniqueness is
// checked in order, through a Go map of the identities that findKeyEntry compares, so that loading costs O(n) and the
// first duplicate is reported at its index.
func (profile *DeviceProfile) decodeKeyEntries(location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey("trustee_public_keys")
	keyEntryMaps := profile.document.Get("trustee_public_keys")
	if !isArray(keyEntryMaps) {
		return common.ErrInvalidProfile
	}
	keyEntries := make([]keyEntry, 0, len(keyEntryMaps.Items))
	identities := make(map[keyEntryIdentity]struct{}, len(keyEntryMaps.Items))
	for entryIndex, keyEntryMap := range keyEntryMaps.Items {
		entryPreviousLength := location.pushIndex(entryIndex)
		entry, kind := decodeKeyEntry(keyEntryMap, location)
		if kind != ok {
			return kind
		}
		identity := identityOfKeyEntry(&entry)
		if _, found := identities[identity]; found {
			return common.ErrInvalidProfile // Duplicate (trustee identity, keychain uid, key algo)
		}
		identities[identity] = struct{}{}
		keyEntries = append(keyEntries, entry)
		location.pop(entryPreviousLength)
	}
	for entryIndex := range keyEntries {
		entryPreviousLength := location.pushIndex(entryIndex)
		if kind := checkPublicKeyConstraints(&keyEntries[entryIndex], keyEntryMaps.Items[entryIndex],
			profile.limits); kind != ok {
			return kind
		}
		location.pop(entryPreviousLength)
	}
	location.pop(previousLength)
	profile.keyEntries = keyEntries
	return ok
}

// decodeKeyEntry checks the structure of one entry: exactly trustee, keychain_uid, key_algo and public_key.
func decodeKeyEntry(keyEntryMap *encoding.Value, location *errorLocationPath) (keyEntry, common.ErrorKind) {
	if !isMap(keyEntryMap) {
		return keyEntry{}, common.ErrInvalidProfile
	}
	if kind := checkAllowedKeys(keyEntryMap, []string{"trustee", "keychain_uid", "key_algo", "public_key"},
		location); kind != ok {
		return keyEntry{}, kind
	}
	previousLength := location.pushKey("trustee")
	trustee := keyEntryMap.Get("trustee")
	if trustee == nil {
		return keyEntry{}, common.ErrInvalidProfile
	}
	if kind := validateTrustee(trustee, location); kind != ok {
		return keyEntry{}, kind
	}
	location.pop(previousLength)
	keychainUID := keyEntryMap.Get("keychain_uid")
	if !isUUID(keychainUID) {
		return keyEntry{}, location.failAtKey("keychain_uid", common.ErrInvalidProfile)
	}
	keyAlgoName, _ := textOf(keyEntryMap.Get("key_algo"))
	cipherAlgo, found := primitives.AsymmetricCipherAlgoFromName(keyAlgoName)
	if !found {
		return keyEntry{}, location.failAtKey("key_algo", common.ErrInvalidProfile)
	}
	if kind := checkPublicKeyStructure(keyEntryMap, cipherAlgo, location); kind != ok {
		return keyEntry{}, kind
	}
	return keyEntry{keychainUID: keychainUID.UUID, cipherAlgo: cipherAlgo, trustee: trustee}, ok
}

// checkPublicKeyStructure checks public_key: a map with exactly the byte strings modulus and public_exponent for
// RSA_OAEP, a byte string of the key size for the others.
func checkPublicKeyStructure(keyEntryMap *encoding.Value, cipherAlgo primitives.AsymmetricCipherAlgo,
	location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey("public_key")
	publicKey := keyEntryMap.Get("public_key")
	if publicKey == nil {
		return common.ErrInvalidProfile
	}
	switch cipherAlgo {
	case primitives.RSAOAEP:
		if !isMap(publicKey) {
			return common.ErrInvalidProfile
		}
		if kind := checkAllowedKeys(publicKey, []string{"modulus", "public_exponent"}, location); kind != ok {
			return kind
		}
		for _, key := range []string{"modulus", "public_exponent"} {
			if field := publicKey.Get(key); field == nil || field.Kind != encoding.KindBytes {
				return location.failAtKey(key, common.ErrInvalidProfile)
			}
		}
	default:
		expectedLength := primitives.X25519KeySize
		if cipherAlgo == primitives.MLKEM768Cipher {
			expectedLength = primitives.MLKEM768PublicKeySize
		}
		if publicKey.Kind != encoding.KindBytes || len(publicKey.Bytes) != expectedLength {
			return common.ErrInvalidProfile
		}
	}
	location.pop(previousLength)
	return ok
}

// checkPublicKeyConstraints checks the key of an entry whose structure was checked, and makes its public key.
func checkPublicKeyConstraints(entry *keyEntry, keyEntryMap *encoding.Value,
	limits common.EncryptorLimits) common.ErrorKind {
	publicKey := keyEntryMap.Get("public_key")
	switch entry.cipherAlgo {
	case primitives.RSAOAEP:
		modulus, publicExponent := publicKey.Get("modulus").Bytes, publicKey.Get("public_exponent").Bytes
		if err := primitives.CheckRSAPublicKey(modulus, publicExponent, limits.MaxRSAModulusBits()); err != nil {
			return common.KindOf(err)
		}
		rsaKey, err := primitives.NewRSAPublicKey(modulus, publicExponent)
		if err != nil {
			return common.ErrInternalError // A constrained key is valid here
		}
		entry.publicKey = &primitives.AsymmetricPublicKey{Algo: entry.cipherAlgo, RSA: rsaKey}
	case primitives.ECIESX25519:
		if err := primitives.CheckX25519PublicKey(publicKey.Bytes); err != nil {
			return common.KindOf(err)
		}
		entry.publicKey = &primitives.AsymmetricPublicKey{Algo: entry.cipherAlgo, KeyBytes: publicKey.Bytes}
	case primitives.MLKEM768Cipher:
		if err := primitives.CheckMLKEM768PublicKey(publicKey.Bytes); err != nil {
			return common.KindOf(err)
		}
		entry.publicKey = &primitives.AsymmetricPublicKey{Algo: entry.cipherAlgo, KeyBytes: publicKey.Bytes}
	default:
		return common.ErrInternalError
	}
	return ok
}

// findLayerPublicKey returns the public key of a validated asymmetric key cipher layer: the entry of its trustee, of
// its keychain uid (the root one unless the layer has its own) and of its algorithm; the missing-public-key error when
// the profile has none.
func (profile *DeviceProfile) findLayerPublicKey(keyCipherLayer *encoding.Value) (*primitives.AsymmetricPublicKey,
	common.ErrorKind) {
	algoName, _ := textOf(keyCipherLayer.Get("key_cipher_algo"))
	layerKind, _, cipherAlgo := keyCipherLayerKindOf(algoName)
	if layerKind != asymmetricLayer {
		return nil, common.ErrInternalError // Layers are validated at load time
	}
	keychainUID := profile.rootKeychainUID
	if layerKeychainUID := keyCipherLayer.Get("keychain_uid"); layerKeychainUID != nil {
		keychainUID = layerKeychainUID.UUID
	}
	trustee := keyCipherLayer.Get("key_cipher_trustee")
	entryIndex := findKeyEntry(profile.keyEntries, trustee, keychainUID, cipherAlgo)
	if entryIndex < 0 {
		return nil, common.ErrMissingPublicKey
	}
	return profile.keyEntries[entryIndex].publicKey, ok
}

func (profile *DeviceProfile) resolveAllLayers(location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey("cryptoconf")
	listPreviousLength := location.pushKey("payload_cipher_layers")
	for layerIndex, payloadCipherLayer := range profile.cryptoconf.Get("payload_cipher_layers").Items {
		layerPreviousLength := location.pushIndex(layerIndex)
		if kind := profile.resolveKeyCipherLayers(payloadCipherLayer, location); kind != ok {
			return kind
		}
		location.pop(layerPreviousLength)
	}
	location.pop(listPreviousLength)
	location.pop(previousLength)
	return ok
}

func (profile *DeviceProfile) resolveKeyCipherLayers(value *encoding.Value,
	location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey("key_cipher_layers")
	for layerIndex, keyCipherLayer := range value.Get("key_cipher_layers").Items {
		layerPreviousLength := location.pushIndex(layerIndex)
		if kind := profile.resolveKeyCipherLayer(keyCipherLayer, location); kind != ok {
			return kind
		}
		location.pop(layerPreviousLength)
	}
	location.pop(previousLength)
	return ok
}

func (profile *DeviceProfile) resolveKeyCipherLayer(keyCipherLayer *encoding.Value,
	location *errorLocationPath) common.ErrorKind {
	if shards := keyCipherLayer.Get("key_shared_secret_shards"); shards != nil {
		previousLength := location.pushKey("key_shared_secret_shards")
		for shardIndex, shard := range shards.Items {
			shardPreviousLength := location.pushIndex(shardIndex)
			if kind := profile.resolveKeyCipherLayers(shard, location); kind != ok {
				return kind
			}
			location.pop(shardPreviousLength)
		}
		location.pop(previousLength)
		return ok
	}
	if keyCipherLayer.Get("key_cipher_layers") != nil {
		return profile.resolveKeyCipherLayers(keyCipherLayer, location)
	}
	_, kind := profile.findLayerPublicKey(keyCipherLayer)
	return kind
}
