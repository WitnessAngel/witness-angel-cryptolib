// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Cryptoconf validation: a mirror of CRYPTOCONF_SCHEMA_PYTHON of wacryptolib (closed maps, known algorithms, trustee
// grammar), plus the rules of devices: a mandatory root keychain uid, no signature, and a cap on the nesting of key
// cipher layers; and the specification's cap of 30 shards per shared secret (section 3.7). Checks run in the order of the C library, so that every implementation reports the same fault at the
// same location.

import (
	"slices"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// SharedSecretAlgoMarker is the key_cipher_algo of shared secret layers.
const SharedSecretAlgoMarker = "[SHARED_SECRET]"

// SUPPORTED_HASH_ALGOS and SUPPORTED_SIGNATURE_ALGOS of wacryptolib, for the signature conf grammar
var (
	hashAlgoNames      = []string{"SHA256", "SHA512", "SHA3_256", "SHA3_512"}
	signatureAlgoNames = []string{"DSA_DSS", "ECC_DSS", "ML_DSA_65", "RSA_PSS"}
)

// keyCipherLayerKind is what a key cipher layer is, by its key_cipher_algo.
type keyCipherLayerKind int

const (
	unknownLayer keyCipherLayerKind = iota
	sharedSecretLayer
	symmetricLayer
	asymmetricLayer
)

// keyCipherLayerKindOf returns the kind of a key_cipher_algo, with its symmetric or asymmetric cipher.
func keyCipherLayerKindOf(name string) (keyCipherLayerKind, primitives.SymmetricCipherAlgo,
	primitives.AsymmetricCipherAlgo) {
	if name == SharedSecretAlgoMarker {
		return sharedSecretLayer, 0, 0
	}
	if algo, found := primitives.SymmetricCipherAlgoFromName(name); found {
		return symmetricLayer, algo, 0
	}
	if algo, found := primitives.AsymmetricCipherAlgoFromName(name); found {
		return asymmetricLayer, 0, algo
	}
	return unknownLayer, 0, 0
}

func textOf(value *encoding.Value) (string, bool) {
	if value == nil {
		return "", false
	}
	return value.TextOf()
}

func textIsOneOf(value *encoding.Value, names []string) bool {
	text, found := textOf(value)
	return found && slices.Contains(names, text)
}

func textIs(value *encoding.Value, expected string) bool {
	text, found := textOf(value)
	return found && text == expected
}

func isMap(value *encoding.Value) bool {
	return value != nil && value.Kind == encoding.KindMap
}

func isArray(value *encoding.Value) bool {
	return value != nil && value.Kind == encoding.KindArray
}

func isUUID(value *encoding.Value) bool {
	return value != nil && value.Kind == encoding.KindUUID
}

func isText(value *encoding.Value) bool {
	return value != nil && value.Kind == encoding.KindText
}

func checkMap(value *encoding.Value) common.ErrorKind {
	if isMap(value) {
		return ok
	}
	return common.ErrInvalidProfile
}

// checkAllowedKeys fails at the first key of a map, in key order, that is not in allowedKeys.
func checkAllowedKeys(value *encoding.Value, allowedKeys []string, location *errorLocationPath) common.ErrorKind {
	if !isMap(value) {
		return common.ErrInvalidProfile
	}
	for _, entry := range value.Map.Entries() {
		if !slices.Contains(allowedKeys, entry.Key) {
			return location.failAtKey(entry.Key, common.ErrInvalidProfile)
		}
	}
	return ok
}

// checkTypedValue fails at key unless its value is present (or optional and absent) and of the expected type.
func checkTypedValue(value *encoding.Value, key string, isRequired bool, hasExpectedType func(*encoding.Value) bool,
	location *errorLocationPath) common.ErrorKind {
	field := value.Get(key)
	if field == nil && !isRequired {
		return ok
	}
	if field != nil && hasExpectedType(field) {
		return ok
	}
	return location.failAtKey(key, common.ErrInvalidProfile)
}

// validateTrustee checks a trustee: local_keyfactory, authenticator (with its keystore uid and optional owner) or
// jsonrpc_api (with its URL), without any other key.
func validateTrustee(trustee *encoding.Value, location *errorLocationPath) common.ErrorKind {
	if kind := checkMap(trustee); kind != ok {
		return kind
	}
	trusteeType, _ := textOf(trustee.Get("trustee_type"))
	switch trusteeType {
	case "local_keyfactory":
		return checkAllowedKeys(trustee, []string{"trustee_type"}, location)
	case "authenticator":
		if kind := checkAllowedKeys(trustee, []string{"trustee_type", "keystore_uid", "keystore_owner"},
			location); kind != ok {
			return kind
		}
		if kind := checkTypedValue(trustee, "keystore_uid", true, isUUID, location); kind != ok {
			return kind
		}
		return checkTypedValue(trustee, "keystore_owner", false, isText, location)
	case "jsonrpc_api":
		if kind := checkAllowedKeys(trustee, []string{"trustee_type", "jsonrpc_url"}, location); kind != ok {
			return kind
		}
		return checkTypedValue(trustee, "jsonrpc_url", true, isText, location)
	}
	return location.failAtKey("trustee_type", common.ErrInvalidProfile)
}

// leavesAreEqual compares two UUID leaves or two text leaves, both absent counting as equal.
func leavesAreEqual(valueA, valueB *encoding.Value) bool {
	switch {
	case valueA == nil && valueB == nil:
		return true
	case valueA == nil || valueB == nil:
		return false
	case valueA.Kind == encoding.KindUUID && valueB.Kind == encoding.KindUUID:
		return valueA.UUID == valueB.UUID
	case valueA.Kind == encoding.KindText && valueB.Kind == encoding.KindText:
		return valueA.Text == valueB.Text
	}
	return false
}

// trusteeIdentitiesAreEqual tells whether two validated trustees designate the same one: same type, and same
// keystore uid (authenticators) or same URL (JSON-RPC APIs). The keystore owner is a label, not part of the identity.
func trusteeIdentitiesAreEqual(trusteeA, trusteeB *encoding.Value) bool {
	trusteeType := trusteeA.Get("trustee_type")
	if !leavesAreEqual(trusteeType, trusteeB.Get("trustee_type")) {
		return false
	}
	if textIs(trusteeType, "authenticator") {
		return leavesAreEqual(trusteeA.Get("keystore_uid"), trusteeB.Get("keystore_uid"))
	}
	if textIs(trusteeType, "jsonrpc_api") {
		return leavesAreEqual(trusteeA.Get("jsonrpc_url"), trusteeB.Get("jsonrpc_url"))
	}
	return true
}

// validateSignatureConf checks a signature conf of a signature list: payload_digest_algo, payload_signature_algo,
// payload_signature_trustee and an optional keychain_uid.
func validateSignatureConf(signatureConf *encoding.Value, location *errorLocationPath) common.ErrorKind {
	if kind := checkMap(signatureConf); kind != ok {
		return kind
	}
	if kind := checkAllowedKeys(signatureConf, []string{"payload_digest_algo", "payload_signature_algo",
		"payload_signature_trustee", "keychain_uid"}, location); kind != ok {
		return kind
	}
	if !textIsOneOf(signatureConf.Get("payload_digest_algo"), hashAlgoNames) {
		return location.failAtKey("payload_digest_algo", common.ErrInvalidProfile)
	}
	if !textIsOneOf(signatureConf.Get("payload_signature_algo"), signatureAlgoNames) {
		return location.failAtKey("payload_signature_algo", common.ErrInvalidProfile)
	}
	previousLength := location.pushKey("payload_signature_trustee")
	trustee := signatureConf.Get("payload_signature_trustee")
	if trustee == nil {
		return common.ErrInvalidProfile
	}
	if kind := validateTrustee(trustee, location); kind != ok {
		return kind
	}
	location.pop(previousLength)
	return checkTypedValue(signatureConf, "keychain_uid", false, isUUID, location)
}

// validateSignatureList checks a signature list item by item, then refuses it if non-empty (signatures are not
// supported).
func validateSignatureList(value *encoding.Value, key string, location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey(key)
	signatureList := value.Get(key)
	if !isArray(signatureList) {
		return common.ErrInvalidProfile
	}
	for itemIndex, signatureConf := range signatureList.Items {
		itemPreviousLength := location.pushIndex(itemIndex)
		if kind := validateSignatureConf(signatureConf, location); kind != ok {
			return kind
		}
		location.pop(itemPreviousLength)
	}
	if len(signatureList.Items) > 0 {
		return common.ErrUnsupportedSignature
	}
	location.pop(previousLength)
	return ok
}

func validateSharedSecretLayer(layer *encoding.Value, nestingLevel int, limits common.EncryptorLimits,
	location *errorLocationPath) common.ErrorKind {
	if kind := checkAllowedKeys(layer, []string{"key_cipher_algo", "key_shared_secret_shards",
		"key_shared_secret_threshold"}, location); kind != ok {
		return kind
	}
	if kind := checkTypedValue(layer, "key_shared_secret_shards", true, isArray, location); kind != ok {
		return kind
	}
	shards := layer.Get("key_shared_secret_shards").Items
	previousLength := location.pushKey("key_shared_secret_shards")
	if len(shards) == 0 {
		return common.ErrInvalidProfile // An empty list is the fault, whatever the threshold, as in the C library
	}
	// Section 3.7: at most 30 shards, checked before the shards themselves
	if len(shards) > common.MaxSharedSecretShardCount {
		return common.ErrInvalidProfile
	}
	for shardIndex, shard := range shards {
		shardPreviousLength := location.pushIndex(shardIndex)
		if kind := checkMap(shard); kind != ok {
			return kind
		}
		if kind := checkAllowedKeys(shard, []string{"key_cipher_layers"}, location); kind != ok {
			return kind
		}
		if kind := validateKeyCipherLayers(shard, nestingLevel+1, limits, location); kind != ok {
			return kind
		}
		location.pop(shardPreviousLength)
	}
	location.pop(previousLength)
	threshold := layer.Get("key_shared_secret_threshold")
	if threshold != nil && threshold.Kind == encoding.KindInteger && threshold.Integer >= 1 &&
		threshold.Integer <= int64(len(shards)) {
		return ok
	}
	return location.failAtKey("key_shared_secret_threshold", common.ErrInvalidProfile)
}

func validateKeyCipherLayer(layer *encoding.Value, nestingLevel int, limits common.EncryptorLimits,
	location *errorLocationPath) common.ErrorKind {
	if kind := checkMap(layer); kind != ok {
		return kind
	}
	algoName, found := textOf(layer.Get("key_cipher_algo"))
	if !found {
		return location.failAtKey("key_cipher_algo", common.ErrInvalidProfile)
	}
	layerKind, _, _ := keyCipherLayerKindOf(algoName)
	switch layerKind {
	case sharedSecretLayer:
		return validateSharedSecretLayer(layer, nestingLevel, limits, location)
	case symmetricLayer:
		if kind := checkAllowedKeys(layer, []string{"key_cipher_algo", "key_cipher_layers"}, location); kind != ok {
			return kind
		}
		return validateKeyCipherLayers(layer, nestingLevel+1, limits, location)
	case asymmetricLayer:
		if kind := checkAllowedKeys(layer, []string{"key_cipher_algo", "key_cipher_trustee", "keychain_uid"},
			location); kind != ok {
			return kind
		}
		previousLength := location.pushKey("key_cipher_trustee")
		trustee := layer.Get("key_cipher_trustee")
		if trustee == nil {
			return common.ErrInvalidProfile
		}
		if kind := validateTrustee(trustee, location); kind != ok {
			return kind
		}
		location.pop(previousLength)
		return checkTypedValue(layer, "keychain_uid", false, isUUID, location)
	}
	return location.failAtKey("key_cipher_algo", common.ErrInvalidProfile)
}

// validateKeyCipherLayers checks the non-empty key_cipher_layers list of a map, at nestingLevel (1 for those of
// payload cipher layers).
func validateKeyCipherLayers(value *encoding.Value, nestingLevel int, limits common.EncryptorLimits,
	location *errorLocationPath) common.ErrorKind {
	previousLength := location.pushKey("key_cipher_layers")
	layers := value.Get("key_cipher_layers")
	if !isArray(layers) || len(layers.Items) == 0 {
		return common.ErrInvalidProfile
	}
	if nestingLevel > limits.MaxKeyCipherNestingDepth() {
		return common.ErrNestingTooDeep
	}
	for layerIndex, layer := range layers.Items {
		layerPreviousLength := location.pushIndex(layerIndex)
		if kind := validateKeyCipherLayer(layer, nestingLevel, limits, location); kind != ok {
			return kind
		}
		location.pop(layerPreviousLength)
	}
	location.pop(previousLength)
	return ok
}

func validatePayloadCipherLayer(layer *encoding.Value, limits common.EncryptorLimits,
	location *errorLocationPath) common.ErrorKind {
	if kind := checkMap(layer); kind != ok {
		return kind
	}
	if kind := checkAllowedKeys(layer, []string{"payload_cipher_algo", "payload_ciphertext_signatures",
		"payload_signatures", "key_cipher_layers"}, location); kind != ok {
		return kind
	}
	algoName, _ := textOf(layer.Get("payload_cipher_algo"))
	if _, found := primitives.SymmetricCipherAlgoFromName(algoName); !found {
		return location.failAtKey("payload_cipher_algo", common.ErrInvalidProfile)
	}
	// The Python schema is an Or of two closed schemas, one per signature list name: exactly one is required
	hasSignatures := layer.Get("payload_ciphertext_signatures") != nil
	hasLegacySignatures := layer.Get("payload_signatures") != nil
	if hasSignatures && hasLegacySignatures {
		return common.ErrInvalidProfile
	}
	signatureListKey := "payload_ciphertext_signatures"
	if hasLegacySignatures {
		signatureListKey = "payload_signatures"
	}
	if kind := validateSignatureList(layer, signatureListKey, location); kind != ok {
		return kind
	}
	return validateKeyCipherLayers(layer, 1, limits, location)
}

// validateCryptoconf checks a cryptoconf. On failure, location points at the fault, relative to its value on entry.
func validateCryptoconf(cryptoconf *encoding.Value, limits common.EncryptorLimits,
	location *errorLocationPath) common.ErrorKind {
	if kind := checkMap(cryptoconf); kind != ok {
		return kind
	}
	if kind := checkAllowedKeys(cryptoconf, []string{"payload_cipher_layers", "payload_plaintext_signatures",
		"keychain_uid"}, location); kind != ok {
		return kind
	}
	if cryptoconf.Get("payload_plaintext_signatures") != nil {
		if kind := validateSignatureList(cryptoconf, "payload_plaintext_signatures", location); kind != ok {
			return kind
		}
	}
	previousLength := location.pushKey("payload_cipher_layers")
	payloadCipherLayers := cryptoconf.Get("payload_cipher_layers")
	if !isArray(payloadCipherLayers) || len(payloadCipherLayers.Items) == 0 {
		return common.ErrInvalidProfile
	}
	for layerIndex, layer := range payloadCipherLayers.Items {
		layerPreviousLength := location.pushIndex(layerIndex)
		if kind := validatePayloadCipherLayer(layer, limits, location); kind != ok {
			return kind
		}
		location.pop(layerPreviousLength)
	}
	location.pop(previousLength)
	// Optional in wacryptolib, mandatory here
	return checkTypedValue(cryptoconf, "keychain_uid", true, isUUID, location)
}

// ValidateCryptoconf checks a cryptoconf with the rules of device profiles, the error locations being relative to
// the cryptoconf.
func ValidateCryptoconf(cryptoconf *encoding.Value, limits common.EncryptorLimits) error {
	var location errorLocationPath
	if kind := validateCryptoconf(cryptoconf, limits, &location); kind != ok {
		return location.toError(kind)
	}
	return nil
}
