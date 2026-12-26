// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func concatenated(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// Task 4.4: RSA-OAEP

func vectorRSAKey(t *testing.T) *RSAPublicKey {
	t.Helper()
	vector := loadPrimitiveVectors(t).RSAOAEP
	key, err := NewRSAPublicKey(vector.Modulus, vector.PublicExponent)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func chunksOf(t *testing.T, cipherdict *encoding.Value) [][]byte {
	t.Helper()
	if keys := keysOf(cipherdict); len(keys) != 1 || keys[0] != "ciphertext_chunks" {
		t.Fatalf("RSA-OAEP cipherdict keys %v", keys)
	}
	array := cipherdict.Get("ciphertext_chunks")
	if array == nil || array.Kind != encoding.KindArray {
		t.Fatal("no chunk array")
	}
	var chunks [][]byte
	for _, item := range array.Items {
		if item.Kind != encoding.KindBytes {
			t.Fatal("a chunk is not a byte string")
		}
		chunks = append(chunks, item.Bytes)
	}
	return chunks
}

func TestRSAOAEPEncodingAndChunksFollowPycryptodome(t *testing.T) {
	vector := loadPrimitiveVectors(t).RSAOAEP
	if len(vector.Modulus) != 256 || len(vector.Message) != 60 || len(vector.Seed) != 64 {
		t.Fatal("unexpected RSA-OAEP vector sizes")
	}
	seed := [RSAOAEPSeedSize]byte(vector.Seed)
	encodedMessage := make([]byte, len(vector.Modulus))
	if err := RSAOAEPSHA512EncodePadding(vector.Message, &seed, encodedMessage); err != nil {
		t.Fatal(err)
	}
	assertBytes(t, encodedMessage, vector.EncodedMessage, "OAEP encoded message")
	// The longest message of a 2048-bit key is 256 - 130 bytes long
	var otherSeed [RSAOAEPSeedSize]byte
	if err := RSAOAEPSHA512EncodePadding(make([]byte, 126), &otherSeed, make([]byte, 256)); err != nil {
		t.Fatal(err)
	}
	err := RSAOAEPSHA512EncodePadding(make([]byte, 127), &otherSeed, make([]byte, 256))
	assertKind(t, err, common.ErrInvalidArgument, "message too long for OAEP")

	key := vectorRSAKey(t)
	hooks := testsupport.NewReplayedRandomHooks(vector.Seed)
	cipherdict, err := RSAOAEPEncryptIntoChunks(hooks, key, vector.Message)
	if err != nil {
		t.Fatal(err)
	}
	chunks := chunksOf(t, cipherdict)
	if len(chunks) != 1 {
		t.Fatalf("%d chunks", len(chunks))
	}
	assertBytes(t, chunks[0], vector.Ciphertext, "RSA-OAEP ciphertext")
	if !hooks.Exhausted() || hooks.CallCount != 1 {
		t.Fatal("one 64-byte seed per chunk")
	}

	for _, test := range []struct{ plaintextLength, chunkCount int }{{0, 0}, {1, 1}, {60, 1}, {61, 2}, {120, 2},
		{121, 3}} {
		hooks := testsupport.NewDeterministicHooks(7, 0)
		cipherdict, err := RSAOAEPEncryptIntoChunks(hooks, key, bytes.Repeat([]byte{0x5a}, test.plaintextLength))
		if err != nil {
			t.Fatal(err)
		}
		chunks := chunksOf(t, cipherdict)
		if len(chunks) != test.chunkCount || hooks.CallCount != test.chunkCount {
			t.Fatalf("%d bytes: %d chunks, %d draws", test.plaintextLength, len(chunks), hooks.CallCount)
		}
		for _, chunk := range chunks {
			if len(chunk) != 256 {
				t.Fatalf("chunk of %d bytes", len(chunk))
			}
		}
		for _, length := range hooks.RecordedLengths {
			if length != 64 {
				t.Fatalf("draw of %d bytes", length)
			}
		}
	}
	hooks2 := testsupport.NewDeterministicHooks(7, 0)
	hooks2.FailAtCallIndex = 1
	_, err = RSAOAEPEncryptIntoChunks(hooks2, key, make([]byte, 61))
	assertKind(t, err, common.ErrRandomnessFailure, "failing random hook")
}

func leftPadded(input []byte, length int) []byte {
	return append(make([]byte, length-len(input)), input...)
}

func TestRawRSAOperation(t *testing.T) {
	vectors := loadBackendConformanceVectors(t).RawRSA
	largestModulusLength := 0
	for _, vector := range vectors {
		key, err := NewRSAPublicKey(vector.Modulus, vector.PublicExponent)
		if err != nil {
			t.Fatalf("%d-byte modulus: %v", len(vector.Modulus), err)
		}
		output, err := key.RawPublicOperation(leftPadded(vector.Input, len(vector.Modulus)))
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, output, leftPadded(vector.Output, len(vector.Modulus)), "raw RSA")
		largestModulusLength = max(largestModulusLength, len(vector.Modulus))
	}
	if largestModulusLength < 512 {
		t.Fatalf("no 4096-bit raw RSA vector (largest %d bytes)", largestModulusLength)
	}

	key := vectorRSAKey(t)
	modulus := key.Modulus
	if _, err := key.RawPublicOperation(modulus[1:]); !errors.Is(err, common.ErrInvalidArgument) {
		t.Fatal("short input accepted")
	}
	if _, err := key.RawPublicOperation(modulus); !errors.Is(err, common.ErrInvalidArgument) {
		t.Fatal("input equal to the modulus accepted")
	}
	evenModulus := append([]byte(nil), modulus...)
	evenModulus[len(evenModulus)-1] &^= 1
	for _, test := range []struct{ modulus, exponent []byte }{
		{evenModulus, []byte{1, 0, 1}},
		{append([]byte{0}, modulus...), []byte{1, 0, 1}},
		{modulus[:189], []byte{1, 0, 1}},
		{modulus, nil},
	} {
		_, err := NewRSAPublicKey(test.modulus, test.exponent)
		assertKind(t, err, common.ErrInvalidArgument, "invalid raw RSA key")
	}
}

// decodedProfileSamples returns the trustee public key entries of each device profile sample.
func decodedProfileSamples(t *testing.T) ([]testsupport.DeviceProfileSample, map[string][]*encoding.Value) {
	t.Helper()
	samples, err := testsupport.LoadDeviceProfileSamples()
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]*encoding.Value{}
	for _, sample := range samples {
		profile, err := encoding.DecodeWACBORSubprofileDocument(sample.CBOR, common.WACBORMaximumNestingDepth)
		if err != nil {
			continue
		}
		if keys := profile.Get("trustee_public_keys"); keys != nil && keys.Kind == encoding.KindArray {
			entries[sample.Name] = keys.Items
		}
	}
	return samples, entries
}

func checkProfileEntryKey(entry *encoding.Value, maximumRSAModulusBits int) error {
	keyAlgo, _ := entry.Get("key_algo").TextOf()
	publicKey := entry.Get("public_key")
	switch keyAlgo {
	case "RSA_OAEP":
		return CheckRSAPublicKey(publicKey.Get("modulus").Bytes, publicKey.Get("public_exponent").Bytes,
			maximumRSAModulusBits)
	case "ECIES_X25519":
		return CheckX25519PublicKey(publicKey.Bytes)
	case "ML_KEM_768":
		return CheckMLKEM768PublicKey(publicKey.Bytes)
	}
	return fmt.Errorf("key_algo %q", keyAlgo)
}

func TestRSAExponentOf256BitsSample(t *testing.T) {
	_, entries := decodedProfileSamples(t)
	sampleEntries := entries["rsa_exponent_of_256_bits"]
	if len(sampleEntries) != 1 {
		t.Fatal("rsa_exponent_of_256_bits has no key entry")
	}
	publicKey := sampleEntries[0].Get("public_key")
	modulus, exponent := publicKey.Get("modulus").Bytes, publicKey.Get("public_exponent").Bytes
	n := new(big.Int).SetBytes(modulus)
	if bitLength := new(big.Int).SetBytes(exponent).BitLen(); bitLength != 256 || n.BitLen() != 2048 {
		t.Fatalf("exponent of %d bits and modulus of %d bits", bitLength, n.BitLen())
	}
	if err := CheckRSAPublicKey(modulus, exponent, 4096); err != nil {
		t.Fatal(err)
	}
	key, err := NewRSAPublicKey(modulus, exponent)
	if err != nil {
		t.Fatal(err)
	}
	// The raw operation against math/big, then a whole encryption
	input := make([]byte, len(modulus))
	input[1], input[100], input[len(input)-1] = 0x42, 0x17, 0x05
	output, err := key.RawPublicOperation(input)
	if err != nil {
		t.Fatal(err)
	}
	expected := new(big.Int).Exp(new(big.Int).SetBytes(input), new(big.Int).SetBytes(exponent), n)
	assertBytes(t, output, expected.FillBytes(make([]byte, len(modulus))), "raw RSA with a 256-bit exponent")
	cipherdict, err := RSAOAEPEncryptIntoChunks(testsupport.NewDeterministicHooks(3, 0), key, make([]byte, 100))
	if err != nil {
		t.Fatal(err)
	}
	if chunks := chunksOf(t, cipherdict); len(chunks) != 2 {
		t.Fatalf("%d chunks", len(chunks))
	}

	// The former valid sample of exponent n - 2 is now refused with the key-constraint error (the profile loading of
	// every sample, with its error location, is checked by the tests of internal/core)
	rejectedEntries := entries["rsa_exponent_of_2048_bits"]
	if len(rejectedEntries) != 1 {
		t.Fatal("rsa_exponent_of_2048_bits has no key entry")
	}
	rejectedKey := rejectedEntries[0].Get("public_key")
	rejectedModulus := new(big.Int).SetBytes(rejectedKey.Get("modulus").Bytes)
	rejectedExponent := new(big.Int).SetBytes(rejectedKey.Get("public_exponent").Bytes)
	if new(big.Int).Sub(rejectedModulus, big.NewInt(2)).Cmp(rejectedExponent) != 0 {
		t.Fatal("the exponent of rsa_exponent_of_2048_bits is not n - 2")
	}
	err = checkProfileEntryKey(rejectedEntries[0], 4096)
	if !errors.Is(err, common.ErrKeyConstraintViolation) {
		t.Fatalf("rsa_exponent_of_2048_bits: %v", err)
	}
}

func TestRSAOAEPChunksOpenWithTheStandardLibrary(t *testing.T) {
	for _, bits := range []int{2048, 4096} {
		privateKey, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		exponent := big.NewInt(int64(privateKey.E)).Bytes()
		if err := CheckRSAPublicKey(privateKey.N.Bytes(), exponent, 4096); err != nil {
			t.Fatal(err)
		}
		key, err := NewRSAPublicKey(privateKey.N.Bytes(), exponent)
		if err != nil {
			t.Fatal(err)
		}
		plaintext := make([]byte, 121)
		for index := range plaintext {
			plaintext[index] = byte(index * 13)
		}
		cipherdict, err := RSAOAEPEncryptIntoChunks(testsupport.NewDeterministicHooks(uint64(bits), 0), key, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		var opened []byte
		for _, chunk := range chunksOf(t, cipherdict) {
			if len(chunk) != bits/8 {
				t.Fatalf("chunk of %d bytes", len(chunk))
			}
			part, err := rsa.DecryptOAEP(sha512.New(), nil, privateKey, chunk, nil)
			if err != nil {
				t.Fatalf("%d bits: rsa.DecryptOAEP: %v", bits, err)
			}
			opened = append(opened, part...)
		}
		assertBytes(t, opened, plaintext, "plaintext opened by rsa.DecryptOAEP")
	}
}

func TestRSAModulusSharedBetweenGoroutines(t *testing.T) {
	vector := loadPrimitiveVectors(t).RSAOAEP
	key := vectorRSAKey(t)
	var group sync.WaitGroup
	failures := make(chan string, 16)
	for range 16 {
		group.Go(func() {
			for range 20 {
				cipherdict, err := RSAOAEPEncryptIntoChunks(testsupport.NewReplayedRandomHooks(vector.Seed), key,
					vector.Message)
				if err != nil {
					failures <- err.Error()
					return
				}
				chunk := cipherdict.Get("ciphertext_chunks").Items[0].Bytes
				if !bytes.Equal(chunk, vector.Ciphertext) {
					failures <- "a different ciphertext"
					return
				}
			}
		})
	}
	group.Wait()
	close(failures)
	for failure := range failures {
		t.Fatal(failure)
	}
}

// Task 4.5: X25519, HPKE with DHKEM

func TestX25519FollowsRFC7748(t *testing.T) {
	vector := loadBackendConformanceVectors(t).RFC7748
	output, err := X25519SharedSecret(vector.Scalar, vector.U)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, output, vector.Output, "X25519 (RFC 7748 5.2)")
	alicePublic, err := X25519PublicKeyFromScalar(vector.AlicePrivate)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, alicePublic, vector.AlicePublic, "X25519 public key (RFC 7748 6.1)")
	shared, err := X25519SharedSecret(vector.AlicePrivate, vector.BobPublic)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, shared, vector.Shared, "X25519 shared secret (RFC 7748 6.1)")
}

func TestHPKEBaseModeSealFollowsRFC9180AndPycryptodome(t *testing.T) {
	vectors := loadPrimitiveVectors(t)
	vector := vectors.RFC9180
	hooks := testsupport.NewReplayedRandomHooks(vector.SKEm)
	enc, sealed, err := HPKEBaseModeSeal(hooks, DHKEMX25519, vector.PKRm, vector.Info, vector.AAD, vector.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, enc, vector.Enc, "HPKE enc (RFC 9180 A.2.1)")
	assertBytes(t, sealed, vector.Ciphertext, "HPKE ciphertext of sequence number 0 (RFC 9180 A.2.1)")
	if !hooks.Exhausted() || hooks.CallCount != 1 {
		t.Fatal("DHKEM X25519 draws its 32-byte scalar in one call")
	}
	// The key schedule on its own
	key, baseNonce, err := hpkeBaseModeKeySchedule(DHKEMX25519.KEMID(), vector.SharedSecret, vector.Info)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, key, vector.Key, "HPKE key")
	assertBytes(t, baseNonce, vector.BaseNonce, "HPKE base nonce")

	for _, test := range []struct {
		kem                        HPKEKEM
		publicKey, randomness      []byte
		plaintext, expectedEnc     []byte
		expectedSealed             []byte
		publicKeyLength, encLength int
	}{
		{DHKEMX25519, vectors.HPKEX25519.PublicKey, vectors.HPKEX25519.EphemeralScalar, vectors.HPKEX25519.Plaintext,
			vectors.HPKEX25519.Enc, vectors.HPKEX25519.Sealed, 32, 32},
		{MLKEM768, vectors.HPKEMLKEM768.PublicKey, vectors.HPKEMLKEM768.Coins, vectors.HPKEMLKEM768.Plaintext,
			vectors.HPKEMLKEM768.Enc, vectors.HPKEMLKEM768.Sealed, 1184, 1088},
	} {
		if test.kem.PublicKeyLength() != test.publicKeyLength || test.kem.EncLength() != test.encLength {
			t.Fatal("KEM sizes")
		}
		hooks := testsupport.NewReplayedRandomHooks(test.randomness)
		enc, sealed, err := HPKEBaseModeSeal(hooks, test.kem, test.publicKey, nil, nil, test.plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if len(enc) != test.encLength || len(sealed) != len(test.plaintext)+16 {
			t.Fatal("HPKE output sizes")
		}
		assertBytes(t, enc, test.expectedEnc, "HPKE enc")
		assertBytes(t, sealed, test.expectedSealed, "HPKE sealed bytes")
		if !hooks.Exhausted() || hooks.CallCount != 1 {
			t.Fatal("the KEM draws 32 bytes in one call")
		}
		// A public key of another length is refused before any draw
		hooks = testsupport.NewReplayedRandomHooks(make([]byte, 32))
		_, _, err = HPKEBaseModeSeal(hooks, test.kem, test.publicKey[1:], nil, nil, test.plaintext)
		assertKind(t, err, common.ErrInvalidArgument, "short public key")
		if hooks.CallCount != 0 {
			t.Fatal("a short public key drew randomness")
		}
		// A failing random hook is reported as such
		_, _, err = HPKEBaseModeSeal(testsupport.NewReplayedRandomHooks(make([]byte, 31)), test.kem, test.publicKey,
			nil, nil, test.plaintext)
		assertKind(t, err, common.ErrRandomnessFailure, "failing random hook")
	}

	// The all-zero shared secret of a low-order X25519 key is refused
	for _, lowOrderPoint := range x25519LowOrderPoints {
		_, _, err := HPKEBaseModeSeal(testsupport.NewDeterministicHooks(1, 0), DHKEMX25519, lowOrderPoint[:], nil,
			nil, []byte("key"))
		assertKind(t, err, common.ErrKeyConstraintViolation, "low-order X25519 key")
	}
}

func TestHPKESealsOpenWithTheStandardLibrary(t *testing.T) {
	x25519PrivateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519Recipient, err := hpke.NewDHKEMPrivateKey(x25519PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	mlkemDecapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	mlkemRecipient, err := hpke.NewMLKEMPrivateKey(mlkemDecapsulationKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		kem       HPKEKEM
		publicKey []byte
		recipient hpke.PrivateKey
	}{
		{DHKEMX25519, x25519PrivateKey.PublicKey().Bytes(), x25519Recipient},
		{MLKEM768, mlkemDecapsulationKey.EncapsulationKey().Bytes(), mlkemRecipient},
	} {
		if test.recipient.KEM().ID() != test.kem.KEMID() {
			t.Fatalf("KEM identifier %#x against %#x", test.recipient.KEM().ID(), test.kem.KEMID())
		}
		for _, plaintextLength := range []int{0, 1, 60, 200} {
			plaintext := bytes.Repeat([]byte{0x3c}, plaintextLength)
			cipherdict, err := HPKEBaseModeSealToCipherdict(testsupport.NewDeterministicHooks(uint64(plaintextLength),
				0), test.kem, test.publicKey, plaintext)
			if err != nil {
				t.Fatal(err)
			}
			if keys := keysOf(cipherdict); len(keys) != 2 || keys[0] != "ciphertext" || keys[1] != "kem_ciphertext" {
				t.Fatalf("HPKE cipherdict keys %v", keys)
			}
			opened, err := hpke.Open(test.recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil,
				concatenated(bytesField(t, cipherdict, "kem_ciphertext"), bytesField(t, cipherdict, "ciphertext")))
			if err != nil {
				t.Fatalf("hpke.Open: %v", err)
			}
			assertBytes(t, opened, plaintext, "plaintext opened by hpke.Open")
		}
	}
}

// Task 4.6: ML-KEM-768

func TestMLKEM768KnownAnswers(t *testing.T) {
	vector := loadBackendConformanceVectors(t).MLKEM768
	ciphertext, sharedSecret, err := MLKEM768EncapsulateDerandomized(vector.PublicKey, vector.Coins)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, ciphertext, vector.Ciphertext, "ML-KEM-768 ciphertext")
	assertBytes(t, sharedSecret, vector.SharedSecret, "ML-KEM-768 shared secret")
	hooks := testsupport.NewReplayedRandomHooks(vector.Coins)
	enc, shared, err := encapsulateMLKEM768(hooks, vector.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, enc, vector.Ciphertext, "ML-KEM-768 ciphertext from hook coins")
	assertBytes(t, shared, vector.SharedSecret, "ML-KEM-768 shared secret from hook coins")
	if !hooks.Exhausted() || hooks.CallCount != 1 {
		t.Fatal("ML-KEM-768 draws its 32 coins in one call")
	}
	for _, test := range []struct{ publicKey, coins []byte }{
		{vector.PublicKey[1:], vector.Coins}, {vector.PublicKey, vector.Coins[1:]},
	} {
		_, _, err := MLKEM768EncapsulateDerandomized(test.publicKey, test.coins)
		assertKind(t, err, common.ErrInvalidArgument, "ML-KEM-768 input of another length")
	}
	unreducedKey := append([]byte(nil), vector.PublicKey...)
	unreducedKey[0], unreducedKey[1] = 0xff, unreducedKey[1]|0x0f
	_, _, err = MLKEM768EncapsulateDerandomized(unreducedKey, vector.Coins)
	// The modulus check belongs to profile loading (CheckMLKEM768PublicKey): a key failing it that crypto/mlkem refuses
	// is a backend failure, as for the Rust backends since their pending fixes (RS-15, design.md)
	assertKind(t, err, common.ErrCryptoBackendFailure, "ML-KEM-768 key with an unreduced coefficient")
	assertKind(t, CheckMLKEM768PublicKey(unreducedKey), common.ErrKeyConstraintViolation,
		"modulus check of an unreduced ML-KEM-768 key")
}

// Task 4.7: Shamir over GF(2^128)

func gf128Element(high, low uint64) [GF128ElementSize]byte {
	var element [GF128ElementSize]byte
	binary.BigEndian.PutUint64(element[:8], high)
	binary.BigEndian.PutUint64(element[8:], low)
	return element
}

func gf128Add(a, b [GF128ElementSize]byte) [GF128ElementSize]byte {
	for index := range a {
		a[index] ^= b[index]
	}
	return a
}

func gf128Invert(a [GF128ElementSize]byte) [GF128ElementSize]byte {
	// a^(2^128 - 2), by square and multiply
	result, power := gf128Element(0, 1), a
	for bitIndex := range 128 {
		if bitIndex >= 1 {
			result = GF128Multiply(&result, &power)
		}
		power = GF128Multiply(&power, &power)
	}
	return result
}

type indexedShard struct {
	index int
	shard []byte
}

// recombine is the Lagrange interpolation at 0 of the given shards, then PKCS#7 unpadding.
func recombine(t *testing.T, shards []indexedShard) []byte {
	t.Helper()
	shardLength := len(shards[0].shard)
	if shardLength%16 != 0 {
		t.Fatal("shard length not a multiple of 16")
	}
	var paddedSecret []byte
	for chunkOffset := 0; chunkOffset < shardLength; chunkOffset += 16 {
		var chunk [GF128ElementSize]byte
		for _, current := range shards {
			x := gf128Element(0, uint64(current.index))
			y := [GF128ElementSize]byte(current.shard[chunkOffset:])
			numerator, denominator := gf128Element(0, 1), gf128Element(0, 1)
			for _, other := range shards {
				if other.index == current.index {
					continue
				}
				otherX := gf128Element(0, uint64(other.index))
				numerator = GF128Multiply(&numerator, &otherX)
				difference := gf128Add(x, otherX)
				denominator = GF128Multiply(&denominator, &difference)
			}
			inverse := gf128Invert(denominator)
			weight := GF128Multiply(&numerator, &inverse)
			term := GF128Multiply(&y, &weight)
			chunk = gf128Add(chunk, term)
		}
		paddedSecret = append(paddedSecret, chunk[:]...)
	}
	paddingLength := int(paddedSecret[len(paddedSecret)-1])
	if paddingLength < 1 || paddingLength > 16 {
		t.Fatal("invalid PKCS#7 padding after recombination")
	}
	for _, b := range paddedSecret[len(paddedSecret)-paddingLength:] {
		if int(b) != paddingLength {
			t.Fatal("invalid PKCS#7 padding after recombination")
		}
	}
	return paddedSecret[:len(paddedSecret)-paddingLength]
}

func TestGF128MultiplicationFollowsTheFieldOfPycryptodome(t *testing.T) {
	one, x := gf128Element(0, 1), gf128Element(0, 2)
	value := gf128Element(0x0123_4567_89ab_cdef, 0x0f1e_2d3c_4b5a_6978)
	zero := gf128Element(0, 0)
	if GF128Multiply(&value, &one) != value || GF128Multiply(&one, &value) != value ||
		GF128Multiply(&value, &zero) != zero {
		t.Fatal("identities")
	}
	// x^127 * x = x^128 = x^7 + x^2 + x + 1
	topBit := gf128Element(1<<63, 0)
	if GF128Multiply(&topBit, &x) != gf128Element(0, 0x87) {
		t.Fatal("reduction")
	}
	other := gf128Element(0xfedc_ba98_7654_3210, 0x8877_6655_4433_2211)
	if GF128Multiply(&value, &other) != GF128Multiply(&other, &value) {
		t.Fatal("commutativity")
	}
	inverse := gf128Invert(value)
	if GF128Multiply(&value, &inverse) != one {
		t.Fatal("inverse")
	}
}

func shardsOf(shards *ShamirShards) [][]byte {
	var list [][]byte
	for index := range shards.Count() {
		list = append(list, shards.Shard(index))
	}
	return list
}

func TestShamirShardsEqualThoseOfPycryptodomeWithInjectedCoefficients(t *testing.T) {
	vector := loadPrimitiveVectors(t).Shamir
	hooks := testsupport.NewReplayedRandomHooks(vector.Coefficients)
	shards, err := ShamirSplitSecretIntoShards(hooks, vector.Secret, vector.ShardCount, vector.ThresholdCount)
	if err != nil {
		t.Fatal(err)
	}
	if shards.Count() != len(vector.Shards) {
		t.Fatalf("%d shards", shards.Count())
	}
	for index, expected := range vector.Shards {
		assertBytes(t, shards.Shard(index), expected, fmt.Sprintf("shard %d", index+1))
	}
	// threshold - 1 coefficients of 16 bytes per 16-byte chunk of the padded secret, each in its own draw
	if !hooks.Exhausted() || hooks.CallCount != 4 {
		t.Fatalf("%d coefficient draws", hooks.CallCount)
	}
	shards.Wipe()
	for _, shard := range shardsOf(shards) {
		if !bytes.Equal(shard, make([]byte, len(shard))) {
			t.Fatal("shards not wiped")
		}
	}
}

func TestShamirShardsRecombineFromAnyThresholdOfThem(t *testing.T) {
	// Secrets shorter than a block, of whole blocks (a full padding block is added), and of several blocks
	for _, secretLength := range []int{0, 1, 15, 16, 17, 32, 43, 60} {
		secret := make([]byte, secretLength)
		for index := range secret {
			secret[index] = byte(index*7 + 3)
		}
		paddedLength := secretLength/16*16 + 16
		for _, counts := range []struct{ shardCount, thresholdCount int }{{1, 1}, {3, 1}, {3, 3}, {5, 3}, {5, 2},
			{30, 4}} {
			hooks := testsupport.NewDeterministicHooks(11, 0)
			split, err := ShamirSplitSecretIntoShards(hooks, secret, counts.shardCount, counts.thresholdCount)
			if err != nil {
				t.Fatal(err)
			}
			shards := shardsOf(split)
			if len(shards) != counts.shardCount {
				t.Fatalf("%d shards", len(shards))
			}
			for _, shard := range shards {
				if len(shard) != paddedLength {
					t.Fatalf("shard of %d bytes", len(shard))
				}
			}
			if hooks.CallCount != (counts.thresholdCount-1)*paddedLength/16 {
				t.Fatalf("%d draws", hooks.CallCount)
			}
			indexed := make([]indexedShard, len(shards))
			for index, shard := range shards {
				indexed[index] = indexedShard{index + 1, shard}
			}
			// The first ones, the last ones, and spread ones
			assertBytes(t, recombine(t, indexed[:counts.thresholdCount]), secret, "first shards")
			assertBytes(t, recombine(t, indexed[counts.shardCount-counts.thresholdCount:]), secret, "last shards")
			step := max(counts.shardCount/counts.thresholdCount, 1)
			var spread []indexedShard
			for index := 0; index < len(indexed) && len(spread) < counts.thresholdCount; index += step {
				spread = append(spread, indexed[index])
			}
			assertBytes(t, recombine(t, spread), secret, "spread shards")
			if counts.thresholdCount == 1 {
				for _, shard := range shards {
					assertBytes(t, shard[:secretLength], secret, "shard of threshold 1")
				}
			}
		}
	}
}

// A nil secret is split as an empty one (C-16 of the pending C fixes, design.md, where a NULL empty secret reached
// memcpy).
func TestShamirSplitsANilSecretAsAnEmptyOne(t *testing.T) {
	fromNil, err := ShamirSplitSecretIntoShards(testsupport.NewDeterministicHooks(12, 0), nil, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	fromEmpty, err := ShamirSplitSecretIntoShards(testsupport.NewDeterministicHooks(12, 0), []byte{}, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	nilShards, emptyShards := shardsOf(fromNil), shardsOf(fromEmpty)
	if len(nilShards) != 3 || len(emptyShards) != 3 {
		t.Fatal("shard count")
	}
	for index := range nilShards {
		assertBytes(t, nilShards[index], emptyShards[index], "shard of a nil secret")
	}
	recombined := recombine(t, []indexedShard{{1, nilShards[0]}, {3, nilShards[2]}})
	if len(recombined) != 0 {
		t.Fatalf("recombined %x", recombined)
	}
}

func TestShamirRefusesInvalidCountsAndReportsRandomFailures(t *testing.T) {
	for _, counts := range []struct{ shardCount, thresholdCount int }{{0, 0}, {3, 0}, {3, 4}, {0, 1},
		{31, 1}, {300, 2}} {
		hooks := testsupport.NewDeterministicHooks(1, 0)
		_, err := ShamirSplitSecretIntoShards(hooks, []byte("secret"), counts.shardCount, counts.thresholdCount)
		assertKind(t, err, common.ErrInvalidArgument, "invalid Shamir counts")
		if hooks.CallCount != 0 {
			t.Fatal("invalid counts drew randomness")
		}
	}
	hooks := testsupport.NewDeterministicHooks(1, 0)
	hooks.FailAtCallIndex = 1
	_, err := ShamirSplitSecretIntoShards(hooks, []byte("secret"), 3, 3)
	assertKind(t, err, common.ErrRandomnessFailure, "failing random hook")
}

// Task 4.8: public key constraints and key wrapping

func TestRSAPublicKeyConstraints(t *testing.T) {
	vector := loadPrimitiveVectors(t).RSAOAEP
	modulus, publicExponent := vector.Modulus, vector.PublicExponent
	check := func(modulus, exponent []byte, maximumBits int) bool {
		err := CheckRSAPublicKey(modulus, exponent, maximumBits)
		if err != nil && !errors.Is(err, common.ErrKeyConstraintViolation) {
			t.Fatalf("not a key-constraint error: %v", err)
		}
		return err == nil
	}
	expect := func(accepted bool, modulus, exponent []byte, maximumBits int, what string) {
		t.Helper()
		if check(modulus, exponent, maximumBits) != accepted {
			t.Fatalf("%s: accepted is not %v", what, accepted)
		}
	}
	expect(true, modulus, publicExponent, 4096, "vector key")
	expect(true, modulus, []byte{3}, 4096, "e = 3")
	expect(true, modulus, []byte{1, 0, 1}, 4096, "e = 65537")
	expect(false, modulus, nil, 4096, "empty exponent")
	expect(false, modulus, []byte{1}, 4096, "e = 1")
	expect(false, modulus, []byte{2}, 4096, "e = 2")
	expect(false, modulus, []byte{1, 0, 0}, 4096, "even exponent")
	expect(false, modulus, []byte{0, 1, 0, 1}, 4096, "exponent with a leading zero")
	expect(false, modulus, modulus, 4096, "e = n")
	aboveModulus := append([]byte(nil), modulus...)
	aboveModulus[0], aboveModulus[1] = 0xff, 0xff
	expect(false, modulus, aboveModulus, 4096, "e > n")
	expect(false, modulus, append([]byte{1}, modulus...), 4096, "longer exponent")
	modulusMinusTwo := append([]byte(nil), modulus...)
	modulusMinusTwo[len(modulusMinusTwo)-1] -= 2
	expect(false, modulus, modulusMinusTwo, 4096, "e = n - 2, above 2^256")
	// 2^256 - 1, the largest odd exponent accepted, coprime with this genuine modulus whose 1024-bit prime factors
	// can't divide it; 2^256 + 1 rejected, though coprime with the modulus
	exponentOf256Bits := bytes.Repeat([]byte{0xff}, 32)
	expect(true, modulus, exponentOf256Bits, 4096, "e = 2^256 - 1")
	exponentOf257Bits := make([]byte, 33)
	exponentOf257Bits[0], exponentOf257Bits[32] = 1, 1
	expect(false, modulus, exponentOf257Bits, 4096, "e = 2^256 + 1")

	expect(false, nil, publicExponent, 4096, "empty modulus")
	evenModulus := append([]byte(nil), modulus...)
	evenModulus[len(evenModulus)-1] &= 0xfe
	expect(false, evenModulus, publicExponent, 4096, "even modulus")
	expect(false, append([]byte{0}, modulus...), publicExponent, 4096, "modulus with a leading zero")
	expect(false, modulus[1:], publicExponent, 4096, "2040-bit modulus")
	modulusOf2047Bits := append([]byte(nil), modulus...)
	modulusOf2047Bits[0] = 0x7f
	expect(false, modulusOf2047Bits, publicExponent, 4096, "2047-bit modulus")

	oddModulus := func(byteLength int) []byte {
		bytes := bytes.Repeat([]byte{0xff}, byteLength)
		bytes[byteLength-1] = 0xfd // 2^(8k) - 3: odd, and not divisible by 3
		return bytes
	}
	expect(true, oddModulus(512), []byte{3}, 4096, "4096 bits")
	expect(false, oddModulus(513), []byte{3}, 4096, "4104 bits")
	expect(true, oddModulus(256), []byte{3}, 2048, "2048 bits under a 2048-bit limit")
	expect(false, oddModulus(257), []byte{3}, 2048, "2056 bits under a 2048-bit limit")
	expect(true, oddModulus(1024), []byte{3}, 8192, "8192 bits under an 8192-bit limit")
	expect(false, oddModulus(1025), []byte{3}, 8192, "8200 bits under an 8192-bit limit")
	// The exponent bound holds whatever the modulus (both exponents are coprime with 2^8192 - 3)
	expect(true, oddModulus(1024), exponentOf256Bits, 8192, "e = 2^256 - 1 with an 8192-bit modulus")
	expect(false, oddModulus(1024), exponentOf257Bits, 8192, "e = 2^256 + 1 with an 8192-bit modulus")

	// 2^2048 - 1 is divisible by 3, 5, 17 and 257
	allOnes := bytes.Repeat([]byte{0xff}, 256)
	for _, sharedFactor := range [][]byte{{3}, {5}, {15}, {1, 1}, {0x0f, 0x0f}} {
		expect(false, allOnes, sharedFactor, 4096, fmt.Sprintf("exponent %x sharing a factor", sharedFactor))
	}
	expect(true, allOnes, []byte{7}, 4096, "7 does not divide 2^2048 - 1")
	expect(true, allOnes, []byte{0x0b}, 4096, "11 does not divide 2^2048 - 1")
}

func TestX25519PublicKeyConstraints(t *testing.T) {
	validKey := loadPrimitiveVectors(t).HPKEX25519.PublicKey
	expect := func(accepted bool, key []byte, what string) {
		t.Helper()
		err := CheckX25519PublicKey(key)
		if err != nil && !errors.Is(err, common.ErrKeyConstraintViolation) {
			t.Fatalf("not a key-constraint error: %v", err)
		}
		if (err == nil) != accepted {
			t.Fatalf("%s: accepted is not %v", what, accepted)
		}
	}
	expect(true, validKey, "vector key")
	expect(false, validKey[:31], "31 bytes")
	expect(false, append(append([]byte(nil), validKey...), 0), "33 bytes")
	expect(false, nil, "empty key")
	key := make([]byte, 32)
	expect(false, key, "0")
	key[0] = 1
	expect(false, key, "1")
	key[0] = 2
	expect(true, key, "2")
	for _, lowOrderPoint := range []string{
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		expect(false, mustHex(lowOrderPoint), lowOrderPoint)
	}
	p := bytes.Repeat([]byte{0xff}, 32)
	p[31] = 0x7f
	for _, lowByte := range []byte{0xed, 0xee, 0xff} {
		p[0] = lowByte
		expect(false, p, fmt.Sprintf("non-canonical, low byte %#x", lowByte))
	}
	p[0] = 0xeb // p - 2
	expect(true, p, "p - 2")
	topBitSet := append([]byte(nil), validKey...)
	topBitSet[31] |= 0x80
	expect(false, topBitSet, "top bit set")
}

func TestMLKEM768PublicKeyConstraints(t *testing.T) {
	validKey := loadPrimitiveVectors(t).HPKEMLKEM768.PublicKey
	expect := func(accepted bool, key []byte, what string) {
		t.Helper()
		err := CheckMLKEM768PublicKey(key)
		if err != nil && !errors.Is(err, common.ErrKeyConstraintViolation) {
			t.Fatalf("not a key-constraint error: %v", err)
		}
		if (err == nil) != accepted {
			t.Fatalf("%s: accepted is not %v", what, accepted)
		}
	}
	if len(validKey) != 1184 {
		t.Fatal("ML-KEM-768 vector key length")
	}
	expect(true, validKey, "vector key")
	expect(false, validKey[:1183], "1183 bytes")
	expect(false, append(append([]byte(nil), validKey...), 0), "1185 bytes")
	for _, tripleOffset := range []int{0, 1149} {
		key := append([]byte(nil), validKey...)
		key[tripleOffset] = 0x01
		key[tripleOffset+1] = key[tripleOffset+1]&0xf0 | 0x0d
		expect(false, key, "first coefficient of 3329")
		key = append([]byte(nil), validKey...)
		key[tripleOffset+1] = key[tripleOffset+1]&0x0f | 0x10
		key[tripleOffset+2] = 0xd0
		expect(false, key, "second coefficient of 3329")
		key = append([]byte(nil), validKey...)
		key[tripleOffset] = 0x00
		key[tripleOffset+1] = key[tripleOffset+1]&0xf0 | 0x0d
		expect(true, key, "coefficient of 3328")
	}
	key := append([]byte(nil), validKey...)
	for index := 1152; index < len(key); index++ {
		key[index] = 0xff
	}
	expect(true, key, "the 32 bytes of rho are free")
}

func TestPublicKeyConstraintsOfTheDeviceProfileSamples(t *testing.T) {
	samples, entries := decodedProfileSamples(t)
	checkedSampleCount := 0
	for _, sample := range samples {
		sampleEntries, ok := entries[sample.Name]
		var failingEntryIndex int
		switch {
		case sample.ExpectedStatus == "WA_STATUS_OK":
			failingEntryIndex = -1
		case sample.ExpectedStatus == "WA_STATUS_KEY_CONSTRAINT_VIOLATION":
			if sample.ExpectedLocation == nil {
				t.Fatalf("%s: no location", sample.Name)
			}
			if _, err := fmt.Sscanf(*sample.ExpectedLocation, "trustee_public_keys[%d]", &failingEntryIndex); err != nil {
				t.Fatalf("%s: location %q", sample.Name, *sample.ExpectedLocation)
			}
		default:
			continue
		}
		if !ok || len(sampleEntries) == 0 {
			t.Fatalf("%s: no key entry", sample.Name)
		}
		for index, entry := range sampleEntries {
			err := checkProfileEntryKey(entry, 4096)
			switch {
			case index == failingEntryIndex:
				assertKind(t, err, common.ErrKeyConstraintViolation, sample.Name)
			case failingEntryIndex < 0 || index < failingEntryIndex:
				if err != nil {
					t.Fatalf("%s: entry %d refused: %v", sample.Name, index, err)
				}
			}
		}
		checkedSampleCount++
	}
	if checkedSampleCount < 40 {
		t.Fatalf("only %d samples checked", checkedSampleCount)
	}
}

func TestAsymmetricKeyStructWrapping(t *testing.T) {
	vectors := loadPrimitiveVectors(t)
	rsaKey, err := NewRSAPublicKey(vectors.RSAOAEP.Modulus, vectors.RSAOAEP.PublicExponent)
	if err != nil {
		t.Fatal(err)
	}
	publicKeys := map[AsymmetricCipherAlgo]*AsymmetricPublicKey{
		RSAOAEP:        {Algo: RSAOAEP, RSA: rsaKey},
		ECIESX25519:    {Algo: ECIESX25519, KeyBytes: vectors.HPKEX25519.PublicKey},
		MLKEM768Cipher: {Algo: MLKEM768Cipher, KeyBytes: vectors.HPKEMLKEM768.PublicKey},
	}
	for _, test := range []struct {
		format                common.DocumentFormat
		expectedRSAChunkCount int
	}{{common.FormatCBOR, 2}, {common.FormatExtendedJSON, 6}} {
		symkey, _ := SymkeyFromParts(AESCBC, bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 16))
		serializedSymkey := symkey.Serialize(test.format)
		keyStruct, err := SerializeKeyStruct(test.format, serializedSymkey.Bytes(), nil)
		if err != nil {
			t.Fatal(err)
		}

		hooks := testsupport.NewDeterministicHooks(3, 0)
		cipherdict, err := AsymmetricWrapKeyStruct(hooks, publicKeys[RSAOAEP], test.format, serializedSymkey.Bytes(),
			nil)
		if err != nil {
			t.Fatal(err)
		}
		chunks := chunksOf(t, cipherdict)
		if len(chunks) != (keyStruct.Len()+59)/60 || len(chunks) != test.expectedRSAChunkCount {
			t.Fatalf("%s: %d RSA-OAEP chunks for a %d-byte key struct", test.format, len(chunks), keyStruct.Len())
		}

		for _, hpkeTest := range []struct {
			algo                AsymmetricCipherAlgo
			kemCiphertextLength int
		}{{ECIESX25519, 32}, {MLKEM768Cipher, 1088}} {
			hooks := testsupport.NewDeterministicHooks(3, 0)
			cipherdict, err := AsymmetricWrapKeyStruct(hooks, publicKeys[hpkeTest.algo], test.format,
				serializedSymkey.Bytes(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if keys := keysOf(cipherdict); len(keys) != 2 || keys[0] != "ciphertext" || keys[1] != "kem_ciphertext" {
				t.Fatalf("HPKE cipherdict keys %v", keys)
			}
			if len(bytesField(t, cipherdict, "kem_ciphertext")) != hpkeTest.kemCiphertextLength ||
				len(bytesField(t, cipherdict, "ciphertext")) != keyStruct.Len()+16 || hooks.CallCount != 1 {
				t.Fatal("HPKE cipherdict sizes or draws")
			}
		}
		keyStruct.Wipe()
		serializedSymkey.Wipe()
	}

	// The key struct: metadata null or a map, key bytes as given
	for _, format := range []common.DocumentFormat{common.FormatCBOR, common.FormatExtendedJSON} {
		metadata := encoding.NewMapValue(encoding.NewMap(encoding.MapEntry{Key: "a", Value: encoding.NewInteger(1)}))
		keyStruct, err := SerializeKeyStruct(format, []byte{1, 2}, metadata)
		if err != nil {
			t.Fatal(err)
		}
		expected := encoding.SerializeToBytes(encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "cryptainer_metadata", Value: metadata},
			encoding.MapEntry{Key: "key_bytes", Value: encoding.NewBytes([]byte{1, 2})},
		)), format)
		assertBytes(t, keyStruct.Bytes(), expected, "key struct with metadata")
		_, err = SerializeKeyStruct(format, []byte{1, 2}, encoding.NewText("not a map"))
		assertKind(t, err, common.ErrInvalidArgument, "non-map metadata")
	}
	if text := string(mustSerializeKeyStructJSON(t)); text !=
		`{"cryptainer_metadata": null, "key_bytes": {"$binary": {"base64": "AQI=", "subType": "00"}}}` {
		t.Fatalf("Extended JSON key struct %s", text)
	}

	for _, name := range []string{"RSA_OAEP", "ECIES_X25519", "ML_KEM_768"} {
		if _, ok := AsymmetricCipherAlgoFromName(name); !ok {
			t.Fatalf("%s refused", name)
		}
	}
	for _, name := range []string{"RSA", "rsa_oaep", "AES_CBC", ""} {
		if _, ok := AsymmetricCipherAlgoFromName(name); ok {
			t.Fatalf("%q accepted", name)
		}
	}
	_, err = AsymmetricEncryptToCipherdict(testsupport.NewDeterministicHooks(1, 0), &AsymmetricPublicKey{}, []byte{1})
	assertKind(t, err, common.ErrInvalidArgument, "unknown asymmetric cipher")
}

func mustSerializeKeyStructJSON(t *testing.T) []byte {
	t.Helper()
	keyStruct, err := SerializeKeyStruct(common.FormatExtendedJSON, []byte{1, 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return keyStruct.Bytes()
}

// Review finding 1: shards that an int cannot address are refused before any allocation or draw, rather than a
// wrapped size making the split panic (65537 shards of 65536 bytes wrapped to 65536 bytes on 386). The counts are
// relative to the int maximum, so that the test means the same on 32-bit and 64-bit platforms (GOARCH=386 go test).
func TestShamirRefusesShardsBeyondTheIntRange(t *testing.T) {
	for _, secretLength := range []int{0, 15, 16, 65520} {
		paddedLength := secretLength + PKCS7PaddingLength(uint64(secretLength))
		hooks := testsupport.NewDeterministicHooks(1, 0)
		_, err := ShamirSplitSecretIntoShards(hooks, make([]byte, secretLength), math.MaxInt/paddedLength+1, 1)
		assertKind(t, err, common.ErrInvalidArgument, fmt.Sprintf("shards of %d bytes beyond the int range",
			paddedLength))
		if hooks.CallCount != 0 {
			t.Fatal("an oversized split drew randomness")
		}
	}
	// The largest count that fits is not refused for its size (one shard of a small secret shows the boundary)
	shards, err := ShamirSplitSecretIntoShards(testsupport.NewDeterministicHooks(1, 0), make([]byte, 16), 1, 1)
	if err != nil || shards.Count() != 1 || len(shards.Shard(0)) != 32 {
		t.Fatal(err)
	}
}

// The RSA-OAEP chunk count, computed without an addition that could exceed the int maximum.
// The raw RSA operation computes at the largest modulus size that profile loading accepts (8192 bits, the bound of
// common.NewEncryptorLimits), so that a profile loaded with it cannot fail later at its RSA operation, which the Rust
// library now checks against its backend (RS-9 of the pending Rust fixes, design.md).
func TestRSARawOperationComputesAtTheLargestAcceptedModulusSize(t *testing.T) {
	modulus := bytes.Repeat([]byte{0xff}, 8192/8)
	modulus[len(modulus)-1] = 0xfd // 2^8192 - 3: odd, and not divisible by 3
	publicExponent := []byte{0x01, 0x00, 0x01}
	if err := CheckRSAPublicKey(modulus, publicExponent, 8192); err != nil {
		t.Fatal(err)
	}
	key, err := NewRSAPublicKey(modulus, publicExponent)
	if err != nil {
		t.Fatal(err)
	}
	input := bytes.Repeat([]byte{0x5a, 0xc3}, len(modulus)/2)
	input[0] = 0x7f
	output, err := key.RawPublicOperation(input)
	if err != nil {
		t.Fatal(err)
	}
	expected := new(big.Int).Exp(new(big.Int).SetBytes(input), new(big.Int).SetBytes(publicExponent),
		new(big.Int).SetBytes(modulus)).FillBytes(make([]byte, len(modulus)))
	assertBytes(t, output, expected, "8192-bit raw RSA operation")
}

func TestRSAOAEPChunkCountDoesNotOverflow(t *testing.T) {
	for length, count := range map[int]int{0: 0, 1: 1, 59: 1, 60: 1, 61: 2, 120: 2, 121: 3,
		math.MaxInt: math.MaxInt/RSAOAEPChunkSize + 1, math.MaxInt - 7: (math.MaxInt - 7) / RSAOAEPChunkSize} {
		if got := RSAOAEPChunkCount(length); got != count {
			t.Errorf("RSAOAEPChunkCount(%d) = %d, not %d", length, got, count)
		}
	}
}
