// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Cryptainer creation, steps 1 to 3: the nesting of key ciphertexts (encryptor specification, section 6.7), the
// draws of section 6.8, and the root and layer fields in each format and location. Cryptainers are read back with
// the test-only reader, and their key ciphertexts are checked by their shapes and sizes: decrypting them is the job
// of the interoperability suite, with wacryptolib.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// nested_all_layer_kinds:
//
//	payload layer 0: AES_EAX, key through [ECIES_X25519 local]
//	payload layer 1: CHACHA20_POLY1305, key through [RSA_OAEP authenticator, SHARED_SECRET 2 of 3:
//	    shard 1: [ECIES_X25519 other authenticator], shard 2: [ML_KEM_768 jsonrpc],
//	    shard 3: [CHACHA20_POLY1305 symmetric layer, its sub-key through [RSA_OAEP local, layer keychain uid]]]
func TestNestedCryptainerHasTheNestingOfTheSpecificationInEachFormat(t *testing.T) {
	for formatIndex, format := range bothFormats {
		isCBOR := format == common.FormatCBOR
		profile := loadSample(t, "nested_all_layer_kinds")
		metadata := sampleMetadataValue(t)
		payload := buildPayload(4099)
		result := mustEncryptPayload(t, newHooks(71+uint64(formatIndex)), profile,
			encryptionSettings{format: format, metadata: sampleMetadata(), chunkLength: 1000}, payload)
		cryptainer := result.cryptainer
		if result.offloadedCiphertext != nil {
			t.Fatal("an offloaded ciphertext for an inline cryptainer")
		}

		payloadLayer0 := mustPath(t, cryptainer, "payload_cipher_layers[0]")
		payloadLayer1 := mustPath(t, cryptainer, "payload_cipher_layers[1]")
		rsaLayer := mustPath(t, payloadLayer1, "key_cipher_layers[0]")
		sharedSecretLayer := mustPath(t, payloadLayer1, "key_cipher_layers[1]")
		symmetricLayer := mustPath(t, sharedSecretLayer, "key_shared_secret_shards[2].key_cipher_layers[0]")
		rsaLocalLayer := mustPath(t, symmetricLayer, "key_cipher_layers[0]")

		// Root fields (section 9.1): nothing else than the cryptoconf's fields and the 5 added ones
		if itemCount(t, cryptainer) != 7 {
			t.Fatalf("%d root fields", itemCount(t, cryptainer))
		}
		if textAt(t, cryptainer, "cryptainer_state") != "FINISHED" ||
			textAt(t, cryptainer, "cryptainer_format") != "cryptainer_1.0" {
			t.Fatal("state or format")
		}
		cryptainerUID := mustPath(t, cryptainer, "cryptainer_uid")
		var timePrefix [8]byte
		binary.BigEndian.PutUint64(timePrefix[:], testsupport.DefaultTime)
		if cryptainerUID.Kind != encoding.KindUUID || !bytes.Equal(cryptainerUID.UUID[:6], timePrefix[2:]) {
			t.Fatal("cryptainer_uid is not a UUID0 of the clock")
		}
		if mustPath(t, cryptainer, "keychain_uid").UUID != samplesRootKeychainUID {
			t.Fatal("keychain_uid")
		}
		if !mustPath(t, cryptainer, "cryptainer_metadata").Equal(metadata) {
			t.Fatal("cryptainer_metadata")
		}
		if itemCount(t, mustPath(t, cryptainer, "payload_ciphertext_struct")) != 2 ||
			textAt(t, cryptainer, "payload_ciphertext_struct.ciphertext_location") != "inline" {
			t.Fatal("payload_ciphertext_struct")
		}
		// AES_EAX then CHACHA20_POLY1305: no padding
		if bytesLength(t, mustPath(t, cryptainer, "payload_ciphertext_struct.ciphertext_value")) != len(payload) {
			t.Fatal("ciphertext length")
		}

		// Payload layer fields: MACs, signature lists, format fields
		for _, payloadLayer := range []*encoding.Value{payloadLayer0, payloadLayer1} {
			if itemCount(t, mustPath(t, payloadLayer, "payload_macs")) != 1 ||
				bytesLength(t, mustPath(t, payloadLayer, "payload_macs.tag")) != 16 {
				t.Fatal("payload_macs")
			}
			if itemCount(t, mustPath(t, payloadLayer, "payload_ciphertext_signatures")) != 0 {
				t.Fatal("payload_ciphertext_signatures")
			}
			checkKeyCiphertextFormat(t, payloadLayer, isCBOR, 5)
		}

		// Only symmetric key layers receive fields: asymmetric layers, shared secrets and shard confs are unchanged
		if itemCount(t, rsaLayer) != 2 || itemCount(t, sharedSecretLayer) != 3 ||
			itemCount(t, mustPath(t, sharedSecretLayer, "key_shared_secret_shards[0]")) != 1 {
			t.Fatal("asymmetric or shared secret layer modified")
		}
		if itemCount(t, rsaLocalLayer) != 3 {
			t.Fatal("the local RSA layer has more than its own keychain uid")
		}
		checkKeyCiphertextFormat(t, symmetricLayer, isCBOR, 3)

		// Payload layer 0: ECIES_X25519(S_F(key struct of S_F(AES_EAX symkey)))
		cipherdict := readKeyCiphertext(t, format, mustPath(t, payloadLayer0, "key_ciphertext"))
		checkAsymmetricCipherdict(t, format, cipherdict, "ECIES_X25519", symkeyLength(t, format, primitives.AESEAX),
			metadata)

		// Symmetric layer: its sub-symkey through RSA_OAEP (local)
		chachaSymkeyLength := symkeyLength(t, format, primitives.ChaCha20Poly1305)
		cipherdict = readKeyCiphertext(t, format, mustPath(t, symmetricLayer, "key_ciphertext"))
		checkAsymmetricCipherdict(t, format, cipherdict, "RSA_OAEP", chachaSymkeyLength, metadata)

		// Payload layer 1: the last layer is the shared secret, whose shards split S_F(RSA_OAEP cipherdict)
		shardCiphertextsDict := readKeyCiphertext(t, format, mustPath(t, payloadLayer1, "key_ciphertext"))
		if itemCount(t, shardCiphertextsDict) != 1 {
			t.Fatal("shard ciphertexts dict")
		}
		shardCiphertexts := mustPath(t, shardCiphertextsDict, "shard_ciphertexts")
		if itemCount(t, shardCiphertexts) != 3 {
			t.Fatal("shard count")
		}
		secretLength := rsaCipherdictLength(format, keyStructLength(t, format, chachaSymkeyLength, metadata))
		shardBytesLength := secretLength/16*16 + 16 // PKCS#7 padded
		for shardIndex, shardCiphertext := range shardCiphertexts.Items {
			serializedShardLength := shardLength(format, shardIndex, shardBytesLength)
			cipherdict := readKeyCiphertext(t, format, shardCiphertext)
			switch shardIndex {
			case 0:
				checkAsymmetricCipherdict(t, format, cipherdict, "ECIES_X25519", serializedShardLength, metadata)
			case 1:
				checkAsymmetricCipherdict(t, format, cipherdict, "ML_KEM_768", serializedShardLength, metadata)
			default:
				// One-shot cipherdict of the symmetric layer over S_F([3, shard3])
				if itemCount(t, cipherdict) != 2 ||
					bytesLength(t, mustPath(t, cipherdict, "ciphertext")) != serializedShardLength ||
					bytesLength(t, mustPath(t, cipherdict, "tag")) != 16 {
					t.Fatal("cipherdict of the symmetric layer")
				}
			}
		}
	}
}

// checkKeyCiphertextFormat checks that a layer has its key_ciphertext_format in WA-CBOR only, and
// jsonFieldCount fields in Extended JSON (one more in WA-CBOR).
func checkKeyCiphertextFormat(t *testing.T, layer *encoding.Value, isCBOR bool, jsonFieldCount int) {
	t.Helper()
	keyCiphertextFormat := getPath(layer, "key_ciphertext_format")
	if isCBOR {
		if text, _ := keyCiphertextFormat.TextOf(); text != "cbor" || itemCount(t, layer) != jsonFieldCount+1 {
			t.Fatal("key_ciphertext_format in WA-CBOR")
		}
	} else if keyCiphertextFormat != nil || itemCount(t, layer) != jsonFieldCount {
		t.Fatal("key_ciphertext_format in Extended JSON")
	}
}

// Minimal profile (AES_CBC, RSA_OAEP), no metadata: payload_macs is {}, the ciphertext is padded, and the metadata
// are null everywhere.
func TestMinimalCryptainerWithoutMetadata(t *testing.T) {
	for _, format := range bothFormats {
		profile := loadSample(t, "minimal_rsa_authenticator")
		hooks := newHooks(72)
		for _, payloadLength := range []int{0, 1, 15, 16, 17, 4096, 10000} {
			result := mustEncryptPayload(t, hooks, profile, encryptionSettings{format: format, chunkLength: 7},
				buildPayload(payloadLength))
			cryptainer := result.cryptainer
			if !mustPath(t, cryptainer, "cryptainer_metadata").IsNull() {
				t.Fatal("metadata")
			}
			if !mustPath(t, cryptainer, "payload_cipher_layers[0].payload_macs").Equal(encoding.NewEmptyMapValue()) {
				t.Fatal("payload_macs")
			}
			if bytesLength(t, mustPath(t, cryptainer, "payload_ciphertext_struct.ciphertext_value")) !=
				(payloadLength/16+1)*16 {
				t.Fatal("padded length")
			}
			cipherdict := readKeyCiphertext(t, format, mustPath(t, cryptainer, "payload_cipher_layers[0].key_ciphertext"))
			checkAsymmetricCipherdict(t, format, cipherdict, "RSA_OAEP", symkeyLength(t, format, primitives.AESCBC),
				nil)
			// 2 RSA-OAEP chunks in WA-CBOR, against 6 in Extended JSON
			expectedChunkCount := 6
			if format == common.FormatCBOR {
				expectedChunkCount = 2
			}
			if itemCount(t, mustPath(t, cipherdict, "ciphertext_chunks")) != expectedChunkCount {
				t.Fatalf("%v: chunk count", format)
			}
		}
	}
}

// The scenario "Draws counted" of the specification, and the order of section 6.8 on the nested sample.
func TestDrawsFollowTheOrderOfTheSpecification(t *testing.T) {
	hooks := newHooks(1)
	profile := loadSample(t, "minimal_rsa_authenticator")
	mustEncryptPayload(t, hooks, profile, encryptionSettings{format: common.FormatCBOR}, buildPayload(100))
	if !slices.Equal(hooks.RecordedLengths, []int{10, 32, 16, 64, 64}) {
		t.Fatalf("draws %v", hooks.RecordedLengths)
	}
	if hooks.ClockCallCount != 1 {
		t.Fatalf("%d clock calls", hooks.ClockCallCount)
	}

	// nested_all_layer_kinds in WA-CBOR with metadata: UUID0; layer 0: AES_EAX symkey, X25519 scalar; layer 1:
	// CHACHA20 symkey, RSA_OAEP seeds of S_F(key struct), Shamir coefficient per 16-byte chunk of the secret, then
	// per shard: X25519 scalar, ML-KEM coins, CHACHA20 sub-symkey then the RSA seeds of its key struct
	format := common.FormatCBOR
	metadata := sampleMetadataValue(t)
	chachaKeyStruct := keyStructLength(t, format, symkeyLength(t, format, primitives.ChaCha20Poly1305), metadata)
	rsaSeeds := func(plaintextLength int) []int {
		return slices.Repeat([]int{64}, (plaintextLength+59)/60)
	}
	secretLength := rsaCipherdictLength(format, chachaKeyStruct)
	chunkCount := secretLength/16 + 1 // PKCS#7 padded
	expected := []int{10, 32, 16, 32, 32, 12}
	expected = append(expected, rsaSeeds(chachaKeyStruct)...)
	expected = append(expected, slices.Repeat([]int{16}, chunkCount)...) // Threshold 2: one coefficient per chunk
	expected = append(expected, 32, 32, 32, 12)
	expected = append(expected, rsaSeeds(chachaKeyStruct)...)
	hooks = newHooks(2)
	mustEncryptPayload(t, hooks, loadSample(t, "nested_all_layer_kinds"),
		encryptionSettings{format: format, metadata: sampleMetadata()}, buildPayload(10))
	if !slices.Equal(hooks.RecordedLengths, expected) {
		t.Fatalf("draws %v, expected %v", hooks.RecordedLengths, expected)
	}
}

func TestEveryCryptainerHasFreshSecrets(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	hooks := newHooks(73)
	payload := buildPayload(100)
	encrypt := func(hooks common.PlatformHooks) *encoding.Value {
		return mustEncryptPayload(t, hooks, profile, encryptionSettings{}, payload).cryptainer
	}
	first, second := encrypt(hooks), encrypt(hooks)
	for _, differentField := range []string{"cryptainer_uid", "payload_cipher_layers[1].key_ciphertext",
		"payload_ciphertext_struct"} {
		if mustPath(t, first, differentField).Equal(mustPath(t, second, differentField)) {
			t.Fatalf("same %s", differentField)
		}
	}
	if !mustPath(t, first, "keychain_uid").Equal(mustPath(t, second, "keychain_uid")) {
		t.Fatal("keychain_uid")
	}
	// The same generator state gives the same cryptainer: nothing else than the hooks is a source of randomness
	if !encrypt(newHooks(5)).Equal(encrypt(newHooks(5))) {
		t.Fatal("not deterministic")
	}
	// With the system hooks, every cryptainer differs too
	systemFirst, systemSecond := encrypt(common.SystemHooks{}), encrypt(nil)
	for _, differentField := range []string{"cryptainer_uid", "payload_cipher_layers[0].key_ciphertext",
		"payload_ciphertext_struct"} {
		if mustPath(t, systemFirst, differentField).Equal(mustPath(t, systemSecond, differentField)) {
			t.Fatalf("same %s with the system hooks", differentField)
		}
	}
}

// The scenario "No clock": the time prefix of the cryptainer uid is zero.
func TestCryptainerUIDWithoutClock(t *testing.T) {
	hooks := newHooks(9)
	hooks.ClockAvailable = false
	hooks.RecordOutputs = true
	result := mustEncryptPayload(t, hooks, loadSample(t, "minimal_rsa_authenticator"), encryptionSettings{},
		buildPayload(3))
	uid := mustPath(t, result.cryptainer, "cryptainer_uid").UUID
	if !bytes.Equal(uid[:6], make([]byte, 6)) {
		t.Fatalf("time prefix %x", uid[:6])
	}
	if hooks.RecordedLengths[0] != 10 {
		t.Fatal("the first draw is not the 10 random bytes of the UUID0")
	}
}

func TestRootAndLayerFieldsOfEachSampleLocationAndFormat(t *testing.T) {
	for _, format := range bothFormats {
		isCBOR := format == common.FormatCBOR
		for _, sample := range []struct {
			name       string
			layerAlgos []string
		}{
			{"nested_all_layer_kinds", []string{"AES_EAX", "CHACHA20_POLY1305"}},
			// payload_signatures: [] becomes payload_ciphertext_signatures
			{"legacy_payload_signatures_alias", []string{"AES_CBC"}},
			{"empty_plaintext_signatures", []string{"AES_CBC"}},
			{"minimal_rsa_authenticator", []string{"AES_CBC"}},
		} {
			for _, isOffloaded := range []bool{false, true} {
				context := fmt.Sprintf("%s in %v, offloaded %v", sample.name, format, isOffloaded)
				profile := loadSample(t, sample.name)
				cryptoconf := profile.Cryptoconf()
				result := mustEncryptPayload(t, newHooks(74), profile,
					encryptionSettings{format: format, isOffloaded: isOffloaded}, buildPayload(50))
				cryptainer := result.cryptainer

				// The cryptoconf fields, and the 5 added ones (the keychain uid was in the cryptoconf)
				if itemCount(t, cryptainer) != itemCount(t, cryptoconf)+5 {
					t.Fatalf("%s: root field count", context)
				}
				if textAt(t, cryptainer, "cryptainer_state") != "FINISHED" ||
					textAt(t, cryptainer, "cryptainer_format") != "cryptainer_1.0" ||
					mustPath(t, cryptainer, "cryptainer_uid").Kind != encoding.KindUUID ||
					mustPath(t, cryptainer, "keychain_uid").UUID != samplesRootKeychainUID ||
					!mustPath(t, cryptainer, "cryptainer_metadata").IsNull() {
					t.Fatalf("%s: root fields", context)
				}
				plaintextSignatures := getPath(cryptainer, "payload_plaintext_signatures")
				conformPlaintextSignatures := getPath(cryptoconf, "payload_plaintext_signatures")
				if (plaintextSignatures == nil) != (conformPlaintextSignatures == nil) ||
					(plaintextSignatures != nil && !plaintextSignatures.Equal(conformPlaintextSignatures)) {
					t.Fatalf("%s: payload_plaintext_signatures", context)
				}
				ciphertextStruct := mustPath(t, cryptainer, "payload_ciphertext_struct")
				expectedCiphertextLength := 50
				if slices.Contains(sample.layerAlgos, "AES_CBC") {
					expectedCiphertextLength = 64
				}
				if isOffloaded {
					if itemCount(t, ciphertextStruct) != 1 ||
						textAt(t, ciphertextStruct, "ciphertext_location") != "offloaded" ||
						len(result.offloadedCiphertext) != expectedCiphertextLength {
						t.Fatalf("%s: offloaded ciphertext", context)
					}
				} else if itemCount(t, ciphertextStruct) != 2 ||
					textAt(t, ciphertextStruct, "ciphertext_location") != "inline" ||
					bytesLength(t, mustPath(t, ciphertextStruct, "ciphertext_value")) != expectedCiphertextLength {
					t.Fatalf("%s: inline ciphertext", context)
				}

				payloadLayers := mustPath(t, cryptainer, "payload_cipher_layers")
				if itemCount(t, payloadLayers) != len(sample.layerAlgos) {
					t.Fatalf("%s: payload layer count", context)
				}
				for layerIndex, payloadLayer := range payloadLayers.Items {
					confLayer := mustPath(t, cryptoconf, fmt.Sprintf("payload_cipher_layers[%d]", layerIndex))
					if textAt(t, payloadLayer, "payload_cipher_algo") != sample.layerAlgos[layerIndex] {
						t.Fatalf("%s: payload_cipher_algo", context)
					}
					// key_ciphertext and payload_macs are added, key_ciphertext_format in WA-CBOR only; the legacy
					// alias is renamed, not duplicated
					checkKeyCiphertextFormat(t, payloadLayer, isCBOR, itemCount(t, confLayer)+2)
					if bytesLength(t, mustPath(t, payloadLayer, "key_ciphertext")) == 0 {
						t.Fatalf("%s: key_ciphertext", context)
					}
					if !mustPath(t, payloadLayer, "payload_ciphertext_signatures").Equal(encoding.NewArray()) ||
						getPath(payloadLayer, "payload_signatures") != nil {
						t.Fatalf("%s: signature lists", context)
					}
					payloadMACs := mustPath(t, payloadLayer, "payload_macs")
					if sample.layerAlgos[layerIndex] == "AES_CBC" {
						if itemCount(t, payloadMACs) != 0 {
							t.Fatalf("%s: payload_macs of AES_CBC", context)
						}
					} else if itemCount(t, payloadMACs) != 1 || bytesLength(t, mustPath(t, payloadMACs, "tag")) != 16 {
						t.Fatalf("%s: payload_macs", context)
					}
					if !mustPath(t, payloadLayer, "key_cipher_layers[0].key_cipher_algo").Equal(
						mustPath(t, confLayer, "key_cipher_layers[0].key_cipher_algo")) {
						t.Fatalf("%s: key cipher layer", context)
					}
				}
				// The profile itself is untouched, and reusable
				if getPath(cryptoconf, "cryptainer_uid") != nil ||
					getPath(cryptoconf, "payload_cipher_layers[0].key_ciphertext") != nil {
					t.Fatalf("%s: the profile was modified", context)
				}
			}
		}
	}
	// The legacy sample does hold the legacy key
	legacyProfile := loadSample(t, "legacy_payload_signatures_alias")
	if getPath(legacyProfile.Cryptoconf(), "payload_cipher_layers[0].payload_signatures") == nil ||
		getPath(legacyProfile.Cryptoconf(), "payload_cipher_layers[0].payload_ciphertext_signatures") != nil {
		t.Fatal("the legacy sample has no legacy key")
	}
}

// Every valid sample profile gives a cryptainer, in each format and location.
func TestEveryValidSampleProfileGivesACryptainer(t *testing.T) {
	validSampleCount := 0
	for _, sample := range deviceProfileSamples(t) {
		if sample.ExpectedStatus != "WA_STATUS_OK" {
			continue
		}
		validSampleCount++
		profile := loadSample(t, sample.Name)
		for _, format := range bothFormats {
			for _, isOffloaded := range []bool{false, true} {
				result, err := encryptPayload(t, newHooks(84), profile, encryptionSettings{format: format,
					metadata: sampleMetadata(), isOffloaded: isOffloaded, chunkLength: 64}, buildPayload(333))
				if err != nil {
					t.Fatalf("%s: %v", sample.Name, err)
				}
				if textAt(t, result.cryptainer, "cryptainer_state") != "FINISHED" ||
					mustPath(t, result.cryptainer, "keychain_uid").UUID != profile.RootKeychainUID() {
					t.Fatalf("%s: root fields", sample.Name)
				}
			}
		}
	}
	if validSampleCount < 19 {
		t.Fatalf("only %d valid samples", validSampleCount)
	}
}
