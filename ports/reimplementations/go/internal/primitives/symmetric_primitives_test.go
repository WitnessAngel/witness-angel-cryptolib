// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	mathrand "math/rand/v2"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func loadPrimitiveVectors(t *testing.T) *testsupport.PrimitiveVectors {
	t.Helper()
	vectors, err := testsupport.LoadPrimitiveVectors()
	if err != nil {
		t.Fatalf("primitive_vectors.json: %v", err)
	}
	return vectors
}

func loadBackendConformanceVectors(t *testing.T) *testsupport.BackendConformanceVectors {
	t.Helper()
	vectors, err := testsupport.LoadBackendConformanceVectors()
	if err != nil {
		t.Fatalf("backend_conformance_vectors.json: %v", err)
	}
	return vectors
}

func assertBytes(t *testing.T, actual, expected []byte, what string) {
	t.Helper()
	if !bytes.Equal(actual, expected) {
		t.Fatalf("%s:\n  actual   %x\n  expected %x", what, actual, expected)
	}
}

func assertKind(t *testing.T, err error, kind common.ErrorKind, what string) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("%s: got %v, want %s", what, err, kind.StatusName())
	}
}

func mustHex(text string) []byte {
	decoded, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return decoded
}

func bytesField(t *testing.T, cipherdict *encoding.Value, key string) []byte {
	t.Helper()
	field := cipherdict.Get(key)
	if field == nil || field.Kind != encoding.KindBytes {
		t.Fatalf("no byte string %q in the cipherdict", key)
	}
	return field.Bytes
}

func keysOf(value *encoding.Value) []string {
	var keys []string
	for _, entry := range value.Map.Entries() {
		keys = append(keys, entry.Key)
	}
	return keys
}

// Task 4.1: UUID0 and symkeys

func TestUUID0HasA48BitTimePrefixAnd80RandomBits(t *testing.T) {
	hooks := testsupport.NewDeterministicHooks(1, 0x0000_0102_0304_0506)
	uuid, err := GenerateUUID0(hooks)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, uuid[:6], []byte{1, 2, 3, 4, 5, 6}, "time prefix")
	reference := testsupport.NewDeterministicHooks(1, 0)
	expectedRandom := make([]byte, 10)
	_ = reference.FillRandom(expectedRandom)
	assertBytes(t, uuid[6:], expectedRandom, "random part")
	if len(hooks.RecordedLengths) != 1 || hooks.RecordedLengths[0] != 10 || hooks.ClockCallCount != 1 {
		t.Fatalf("draws %v, clock calls %d", hooks.RecordedLengths, hooks.ClockCallCount)
	}

	// The two most significant bytes of the time are dropped
	hooks = testsupport.NewDeterministicHooks(1, 0xffee_0102_0304_0506)
	uuid, _ = GenerateUUID0(hooks)
	assertBytes(t, uuid[:6], []byte{1, 2, 3, 4, 5, 6}, "time prefix without the top bytes")

	// The default time of the test drivers, advancing by one unit per call
	hooks = testsupport.NewDeterministicHooks(testsupport.DefaultSeed, testsupport.DefaultTime)
	uuid, _ = GenerateUUID0(hooks)
	assertBytes(t, uuid[:6], mustHex("1012a48a9000"), "default time prefix")
	uuid, _ = GenerateUUID0(hooks)
	assertBytes(t, uuid[:6], mustHex("1012a48a9001"), "next time prefix")
}

func TestUUID0WithoutClockHasAZeroTimePrefix(t *testing.T) {
	hooks := testsupport.NewDeterministicHooks(1, 0)
	hooks.ClockAvailable = false
	uuid, err := GenerateUUID0(hooks)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, uuid[:6], make([]byte, 6), "time prefix without clock")
	if len(hooks.RecordedLengths) != 1 || hooks.RecordedLengths[0] != 10 {
		t.Fatalf("draws %v", hooks.RecordedLengths)
	}
	_, err = GenerateUUID0(testsupport.NewReplayedRandomHooks(make([]byte, 9)))
	assertKind(t, err, common.ErrRandomnessFailure, "exhausted random hook")
	if !errors.Is(err, testsupport.ErrReplayedRandomExhausted) {
		t.Fatalf("the hook's error is not wrapped: %v", err)
	}
}

func TestSymkeysDrawTheirKeyThenTheirIVOrNonce(t *testing.T) {
	for _, test := range []struct {
		name   string
		length int
	}{{"AES_CBC", 16}, {"AES_EAX", 16}, {"CHACHA20_POLY1305", 12}} {
		algo, ok := SymmetricCipherAlgoFromName(test.name)
		if !ok || algo.IVOrNonceLength() != test.length {
			t.Fatalf("%s: %v %v", test.name, ok, algo.IVOrNonceLength())
		}
		hooks := testsupport.NewDeterministicHooks(5, 0)
		symkey, err := GenerateSymkey(hooks, algo)
		if err != nil {
			t.Fatal(err)
		}
		if len(hooks.RecordedLengths) != 2 || hooks.RecordedLengths[0] != 32 ||
			hooks.RecordedLengths[1] != test.length || hooks.ClockCallCount != 0 {
			t.Fatalf("%s: draws %v, clock calls %d", test.name, hooks.RecordedLengths, hooks.ClockCallCount)
		}
		reference := testsupport.NewDeterministicHooks(5, 0)
		expectedKey, expectedIVOrNonce := make([]byte, 32), make([]byte, test.length)
		_ = reference.FillRandom(expectedKey)
		_ = reference.FillRandom(expectedIVOrNonce)
		assertBytes(t, symkey.Key[:], expectedKey, "key")
		assertBytes(t, symkey.IVOrNonce(), expectedIVOrNonce, "IV or nonce")
		symkey.Wipe()
		if symkey.Key != [32]byte{} || symkey.ivOrNonce != [16]byte{} {
			t.Fatal("the symkey is not wiped")
		}
		for failingCallIndex := range 2 {
			hooks := testsupport.NewDeterministicHooks(5, 0)
			hooks.FailAtCallIndex = failingCallIndex
			_, err := GenerateSymkey(hooks, algo)
			assertKind(t, err, common.ErrRandomnessFailure, "failing random hook")
		}
	}
	for _, name := range []string{"AES_GCM", "aes_cbc", "RSA_OAEP", ""} {
		if _, ok := SymmetricCipherAlgoFromName(name); ok {
			t.Fatalf("%q accepted", name)
		}
	}
	hooks := testsupport.NewDeterministicHooks(5, 0)
	_, err := GenerateSymkey(hooks, SymmetricCipherAlgo(0))
	assertKind(t, err, common.ErrInvalidArgument, "unknown cipher")
	if hooks.CallCount != 0 {
		t.Fatal("an unknown cipher drew randomness")
	}
}

// silentHooks report a success without writing anything.
type silentHooks struct{}

func (silentHooks) FillRandom([]byte) error { return nil }

func (silentHooks) UnixTimeInTenThousandthsOfSecond() (uint64, bool) { return 0, false }

func TestAllZeroDrawsOf16BytesOrMoreAreRefused(t *testing.T) {
	// A key of 32 zero bytes is refused, one set bit is enough; the 12 zero bytes of a nonce are taken
	_, err := GenerateSymkey(testsupport.NewReplayedRandomHooks(make([]byte, 44)), ChaCha20Poly1305)
	assertKind(t, err, common.ErrRandomnessFailure, "all-zero key")
	randomBytes := make([]byte, 44)
	randomBytes[31] = 0x80
	symkey, err := GenerateSymkey(testsupport.NewReplayedRandomHooks(randomBytes), ChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, symkey.Key[:], randomBytes[:32], "key")
	assertBytes(t, symkey.IVOrNonce(), randomBytes[32:], "nonce")
	// The 10 random bytes of a UUID0 are taken too
	if _, err := GenerateUUID0(testsupport.NewReplayedRandomHooks(make([]byte, 10))); err != nil {
		t.Fatal(err)
	}
	// A hook that does not write gives no all-zero key
	for _, algo := range []SymmetricCipherAlgo{AESCBC, AESEAX, ChaCha20Poly1305} {
		_, err := GenerateSymkey(silentHooks{}, algo)
		assertKind(t, err, common.ErrRandomnessFailure, "silent random hook")
	}
}

// Task 4.2: AES-CBC, CTR, CMAC, EAX

func TestAESCBCAndCTRFollowSP80038A(t *testing.T) {
	vectors := loadBackendConformanceVectors(t)
	vector := vectors.SP80038A
	symkey, ok := SymkeyFromParts(AESCBC, vector.Key, vector.CBCIV)
	if !ok {
		t.Fatal("SP 800-38A symkey refused")
	}
	cipherdict, err := SymmetricEncryptToCipherdict(symkey, vector.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := bytesField(t, cipherdict, "ciphertext")
	if len(ciphertext) != len(vector.Plaintext)+16 {
		t.Fatalf("CBC length %d", len(ciphertext))
	}
	assertBytes(t, ciphertext[:len(vector.Plaintext)], vector.CBCCiphertext, "AES-256-CBC (SP 800-38A F.2.5)")

	block, _ := aes.NewCipher(vector.Key)
	output := make([]byte, len(vector.Plaintext))
	cipher.NewCTR(block, vector.CTRCounter).XORKeyStream(output, vector.Plaintext)
	assertBytes(t, output, vector.CTRCiphertext, "AES-256-CTR (SP 800-38A F.5.5)")

	// The counter wraps around modulo 2^128, as the EAX mode needs
	wrap := vectors.CTRWraparound
	block, _ = aes.NewCipher(wrap.Key)
	stream := cipher.NewCTR(block, wrap.Counter)
	output = make([]byte, len(wrap.Plaintext))
	stream.XORKeyStream(output, wrap.Plaintext)
	assertBytes(t, output, wrap.Ciphertext, "AES-256-CTR across the counter wrap")
	nextKeystreamBlock := make([]byte, 16)
	stream.XORKeyStream(nextKeystreamBlock, nextKeystreamBlock)
	expectedBlock := make([]byte, 16)
	block.Encrypt(expectedBlock, wrap.NextCounter)
	assertBytes(t, nextKeystreamBlock, expectedBlock, "keystream of the counter after the wrap")
}

func TestAESCMACFollowsSP80038B(t *testing.T) {
	vector := loadPrimitiveVectors(t).CMAC
	block, _ := aes.NewCipher(vector.Key)
	subkey1, subkey2 := AESCMACSubkeys(block)
	assertBytes(t, subkey1[:], vector.Subkey1, "CMAC K1")
	assertBytes(t, subkey2[:], vector.Subkey2, "CMAC K2")
	if len(vector.Cases) != 4 {
		t.Fatalf("%d CMAC cases", len(vector.Cases))
	}
	for _, test := range vector.Cases {
		message := vector.FullMessage[:test.MessageLength]
		mac := ComputeAESCMAC(block, message)
		assertBytes(t, mac[:], test.MAC, "AES-256 CMAC (SP 800-38B D.3)")
		for _, pieceLength := range []int{1, 15, 16, 17} {
			var cmac aesCMAC
			cmac.start(block)
			cmac.update(nil)
			for offset := 0; offset < len(message); offset += pieceLength {
				cmac.update(message[offset:min(offset+pieceLength, len(message))])
				cmac.update(nil)
			}
			mac := cmac.finish()
			assertBytes(t, mac[:], test.MAC, "AES-256 CMAC of a message fed in pieces")
		}
	}
}

func TestAESEAXGivesTheOutputsOfPycryptodome(t *testing.T) {
	vectors := loadPrimitiveVectors(t).EAX
	if len(vectors) < 10 {
		t.Fatalf("%d EAX vectors", len(vectors))
	}
	for _, vector := range vectors {
		symkey, ok := SymkeyFromParts(AESEAX, vector.Key, vector.Nonce)
		if !ok {
			t.Fatal("EAX symkey refused")
		}
		cipherdict, err := SymmetricEncryptToCipherdict(symkey, vector.Message)
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, bytesField(t, cipherdict, "ciphertext"), vector.Ciphertext, "AES-256 EAX ciphertext")
		assertBytes(t, bytesField(t, cipherdict, "tag"), vector.Tag, "AES-256 EAX tag")
	}
}

func encryptInPieces(t *testing.T, symkey *Symkey, plaintext []byte, pieceLengths []int) ([]byte, []byte) {
	t.Helper()
	stream, err := StartSymmetricCipherStream(symkey)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Wipe()
	var ciphertext []byte
	output := make([]byte, len(plaintext)+16)
	offset, call := 0, 0
	for offset < len(plaintext) {
		pieceLength := min(pieceLengths[call%len(pieceLengths)], len(plaintext)-offset)
		call++
		written, err := stream.Encrypt(plaintext[offset:offset+pieceLength], output)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext = append(ciphertext, output[:written]...)
		offset += pieceLength
	}
	var finalOutput [AESBlockSize]byte
	finalLength, tag, err := stream.Finish(&finalOutput)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext = append(ciphertext, finalOutput[:finalLength]...)
	if tag == nil {
		return ciphertext, nil
	}
	return ciphertext, tag[:]
}

func TestSymmetricCipherdictsAndStreams(t *testing.T) {
	vectors := loadPrimitiveVectors(t).SymmetricCipherdicts
	if len(vectors) != 15 {
		t.Fatalf("%d symmetric vectors", len(vectors))
	}
	for _, vector := range vectors {
		algo, ok := SymmetricCipherAlgoFromName(vector.CipherAlgo)
		if !ok || algo.IVOrNonceLength() != len(vector.IVOrNonce) {
			t.Fatalf("%s: IV or nonce length", vector.CipherAlgo)
		}
		symkey, ok := SymkeyFromParts(algo, vector.Key, vector.IVOrNonce)
		if !ok {
			t.Fatal("symkey refused")
		}
		cipherdict, err := SymmetricEncryptToCipherdict(symkey, vector.Plaintext)
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, bytesField(t, cipherdict, "ciphertext"), vector.Ciphertext, "one-shot ciphertext")
		if algo == AESCBC {
			if keys := keysOf(cipherdict); len(keys) != 1 || keys[0] != "ciphertext" {
				t.Fatalf("AES_CBC cipherdict keys %v", keys)
			}
			if len(vector.Ciphertext) != len(vector.Plaintext)/16*16+16 {
				t.Fatal("PKCS#7 padded length")
			}
		} else {
			if keys := keysOf(cipherdict); len(keys) != 2 || keys[0] != "ciphertext" || keys[1] != "tag" {
				t.Fatalf("AEAD cipherdict keys %v", keys)
			}
			assertBytes(t, bytesField(t, cipherdict, "tag"), vector.Tag, "one-shot tag")
		}
		for _, pieceLengths := range [][]int{{1}, {15}, {16}, {17}, {4096}, {1, 15, 17, 0, 31}, {16, 16, 64}} {
			ciphertext, tag := encryptInPieces(t, symkey, vector.Plaintext, pieceLengths)
			assertBytes(t, ciphertext, vector.Ciphertext, "ciphertext streamed in pieces")
			assertBytes(t, tag, vector.Tag, "tag of a streamed encryption")
		}
	}

	// Wrong key or IV sizes and unknown ciphers are refused
	for _, test := range []struct {
		algo                       SymmetricCipherAlgo
		keyLength, ivOrNonceLength int
	}{{AESCBC, 31, 16}, {AESCBC, 32, 12}, {ChaCha20Poly1305, 32, 16}, {SymmetricCipherAlgo(0), 32, 16},
		{SymmetricCipherAlgo(4), 32, 16}} {
		if _, ok := SymkeyFromParts(test.algo, make([]byte, test.keyLength), make([]byte, test.ivOrNonceLength)); ok {
			t.Fatalf("invalid symkey accepted: %+v", test)
		}
	}
	if _, err := StartSymmetricCipherStream(&Symkey{CipherAlgo: SymmetricCipherAlgo(7)}); !errors.Is(err,
		common.ErrInvalidArgument) {
		t.Fatalf("unknown cipher stream: %v", err)
	}

	// A finished stream refuses further use; a too small output is an internal error
	symkey, _ := SymkeyFromParts(AESCBC, make([]byte, 32), make([]byte, 16))
	stream, _ := StartSymmetricCipherStream(symkey)
	if _, err := stream.Encrypt(make([]byte, 17), make([]byte, 15)); !errors.Is(err, common.ErrInternalError) {
		t.Fatalf("short CBC output: %v", err)
	}
	var finalOutput [AESBlockSize]byte
	if _, _, err := stream.Finish(&finalOutput); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Encrypt([]byte{1}, make([]byte, 16)); !errors.Is(err, common.ErrWrongState) {
		t.Fatalf("encryption after Finish: %v", err)
	}
	if _, _, err := stream.Finish(&finalOutput); !errors.Is(err, common.ErrWrongState) {
		t.Fatalf("second Finish: %v", err)
	}
}

// Nil chunks, at the start, between pieces and before Finish, change nothing in any cipher stream (C-16 of the
// pending C fixes, design.md, where a NULL empty input reached memcpy).
func TestNilChunksChangeNothingInTheStreams(t *testing.T) {
	plaintext := []byte("seventeen bytes!!")
	for _, algo := range []SymmetricCipherAlgo{AESCBC, AESEAX, ChaCha20Poly1305} {
		symkey, ok := SymkeyFromParts(algo, make([]byte, 32), make([]byte, algo.IVOrNonceLength()))
		if !ok {
			t.Fatal("symkey refused")
		}
		expectedCiphertext, expectedTag := encryptInPieces(t, symkey, plaintext, []int{len(plaintext)})
		stream, err := StartSymmetricCipherStream(symkey)
		if err != nil {
			t.Fatal(err)
		}
		var ciphertext []byte
		output := make([]byte, 64)
		for _, chunk := range [][]byte{nil, plaintext[:5], nil, nil, plaintext[5:], nil} {
			written, err := stream.Encrypt(chunk, output)
			if err != nil {
				t.Fatalf("%v: %v", algo, err)
			}
			ciphertext = append(ciphertext, output[:written]...)
		}
		var finalOutput [AESBlockSize]byte
		finalLength, tag, err := stream.Finish(&finalOutput)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext = append(ciphertext, finalOutput[:finalLength]...)
		assertBytes(t, ciphertext, expectedCiphertext, "ciphertext with nil chunks")
		if tag != nil {
			assertBytes(t, tag[:], expectedTag, "tag with nil chunks")
		}
		stream.Wipe()
	}
}

func TestPayloadMACs(t *testing.T) {
	var tag [AEADTagSize]byte
	tag[0] = 9
	macs, err := BuildPayloadMACs(AESCBC, nil)
	if err != nil || macs.Map.Len() != 0 {
		t.Fatalf("AES_CBC payload_macs: %v", err)
	}
	macs, err = BuildPayloadMACs(AESEAX, &tag)
	if err != nil || !bytes.Equal(macs.Get("tag").Bytes, tag[:]) {
		t.Fatalf("AES_EAX payload_macs: %v", err)
	}
	if _, err := BuildPayloadMACs(AESCBC, &tag); !errors.Is(err, common.ErrInvalidArgument) {
		t.Fatal("a tag for AES_CBC")
	}
	if _, err := BuildPayloadMACs(ChaCha20Poly1305, nil); !errors.Is(err, common.ErrInvalidArgument) {
		t.Fatal("no tag for an AEAD")
	}
}

// Task 4.3: ChaCha20-Poly1305

func TestChaCha20Poly1305FollowsRFC8439(t *testing.T) {
	vector := loadBackendConformanceVectors(t).RFC8439
	sealed, err := ChaCha20Poly1305Seal(vector.Key, vector.Nonce, vector.AAD, vector.Plaintext)
	if err != nil {
		t.Fatal(err)
	}
	assertBytes(t, sealed, append(append([]byte(nil), vector.Ciphertext...), vector.Tag...),
		"ChaCha20-Poly1305 (RFC 8439 2.8.2)")
	for _, callLengths := range [][]int{{1, 15, 17, 0, 31, 1 << 30}, {16, 16, 64, 1 << 30}, {7}} {
		stream, err := newChaCha20Poly1305Stream(vector.Key, vector.Nonce, vector.AAD)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext := make([]byte, len(vector.Plaintext))
		offset := 0
		for call := 0; offset < len(vector.Plaintext); call++ {
			callLength := min(callLengths[call%len(callLengths)], len(vector.Plaintext)-offset)
			if err := stream.encrypt(vector.Plaintext[offset:offset+callLength],
				ciphertext[offset:offset+callLength]); err != nil {
				t.Fatal(err)
			}
			offset += callLength
		}
		tag, err := stream.finish()
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, ciphertext, vector.Ciphertext, "multi-update ciphertext")
		assertBytes(t, tag[:], vector.Tag, "multi-update tag")
	}
	for _, hasEmptyCall := range []bool{false, true} {
		stream, _ := newChaCha20Poly1305Stream(vector.Key, vector.Nonce, nil)
		if hasEmptyCall {
			if err := stream.encrypt(nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		tag, err := stream.finish()
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, tag[:], vector.EmptyMessageTag, "tag of an empty stream")
	}
	stream, _ := newChaCha20Poly1305Stream(vector.Key, vector.Nonce, nil)
	if err := stream.encrypt(vector.Plaintext[:4], make([]byte, 3)); !errors.Is(err, common.ErrInvalidArgument) &&
		!errors.Is(err, common.ErrInternalError) {
		t.Fatalf("output of another length: %v", err)
	}
	if _, err := newChaCha20Poly1305Stream(vector.Key[:31], vector.Nonce, nil); err == nil {
		t.Fatal("a 31-byte key accepted")
	}
}

func TestChaCha20Poly1305EqualsXCryptoOneShot(t *testing.T) {
	random := mathrand.New(mathrand.NewPCG(1, 2))
	for iteration := range 200 {
		key, nonce := make([]byte, 32), make([]byte, 12)
		for index := range key {
			key[index] = byte(random.Uint32())
		}
		for index := range nonce {
			nonce[index] = byte(random.Uint32())
		}
		plaintext := make([]byte, random.IntN(600))
		for index := range plaintext {
			plaintext[index] = byte(random.Uint32())
		}
		if iteration == 0 {
			plaintext = nil
		}
		aead, _ := chacha20poly1305.New(key)
		expected := aead.Seal(nil, nonce, plaintext, nil)
		symkey, _ := SymkeyFromParts(ChaCha20Poly1305, key, nonce)
		pieceLength := 1 + random.IntN(80)
		ciphertext, tag := encryptInPieces(t, symkey, plaintext, []int{pieceLength, 1 + random.IntN(7)})
		assertBytes(t, append(ciphertext, tag...), expected, "streamed against x/crypto Seal")
		sealed, err := ChaCha20Poly1305Seal(key, nonce, nil, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, sealed, expected, "one-shot against x/crypto Seal")
	}
}

func TestChaCha20Poly1305RefusesDataBeyondTheRFC8439Limit(t *testing.T) {
	symkey, _ := SymkeyFromParts(ChaCha20Poly1305, make([]byte, 32), make([]byte, 12))
	for _, test := range []struct {
		presetLength uint64
		writeLength  int
		accepted     bool
	}{
		{ChaCha20Poly1305MaximumDataLength - 64, 64, true},
		{ChaCha20Poly1305MaximumDataLength - 63, 64, false},
		{ChaCha20Poly1305MaximumDataLength, 0, true},
		{ChaCha20Poly1305MaximumDataLength, 1, false},
		{^uint64(0) - 3, 8, false}, // The sum overflows 64 bits
	} {
		stream, _ := StartSymmetricCipherStream(symkey)
		if !stream.PresetChaCha20Poly1305DataLength(test.presetLength) {
			t.Fatal("not a ChaCha20-Poly1305 stream")
		}
		input := make([]byte, test.writeLength)
		_, err := stream.Encrypt(input, make([]byte, test.writeLength))
		if test.accepted && err != nil {
			t.Fatalf("%+v refused: %v", test, err)
		}
		if !test.accepted {
			assertKind(t, err, common.ErrInvalidArgument, "write beyond the RFC 8439 limit")
		}
		stream.Wipe()
	}
	cbcSymkey, _ := SymkeyFromParts(AESCBC, make([]byte, 32), make([]byte, 16))
	cbcStream, _ := StartSymmetricCipherStream(cbcSymkey)
	if cbcStream.PresetChaCha20Poly1305DataLength(1) {
		t.Fatal("preset on a CBC stream")
	}
}

// Digests, HMAC and HKDF (FIPS 180-4, RFC 4231, RFC 5869)

func TestStandardLibraryDigestsAndHMAC(t *testing.T) {
	vectors := loadBackendConformanceVectors(t)
	for _, vector := range vectors.SHA {
		digest256 := sha256.Sum256(vector.Message)
		digest512 := sha512.Sum512(vector.Message)
		assertBytes(t, digest256[:], vector.SHA256, "SHA-256")
		assertBytes(t, digest512[:], vector.SHA512, "SHA-512")
	}
	for _, vector := range vectors.HMACSHA256 {
		mac := hmac.New(sha256.New, vector.Key)
		mac.Write(vector.Data)
		assertBytes(t, mac.Sum(nil)[:len(vector.MAC)], vector.MAC, "HMAC-SHA256 (RFC 4231)")
	}
}

func TestHKDFSHA256FollowsRFC5869(t *testing.T) {
	vectors := loadPrimitiveVectors(t).HKDFSHA256
	if len(vectors) != 3 {
		t.Fatalf("%d HKDF vectors", len(vectors))
	}
	for _, vector := range vectors {
		prk, err := HKDFSHA256Extract(vector.Salt, vector.IKM)
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, prk, vector.PRK, "HKDF-SHA256 PRK")
		okm, err := HKDFSHA256Expand(prk, vector.Info, vector.Length)
		if err != nil {
			t.Fatal(err)
		}
		assertBytes(t, okm, vector.OKM, "HKDF-SHA256 OKM")
	}
	prk := bytes.Repeat([]byte{7}, 32)
	if okm, err := HKDFSHA256Expand(prk, nil, 255*32); err != nil || len(okm) != 8160 {
		t.Fatalf("longest output: %v", err)
	}
	for _, length := range []int{0, 255*32 + 1} {
		_, err := HKDFSHA256Expand(prk, nil, length)
		assertKind(t, err, common.ErrInvalidArgument, "invalid HKDF length")
	}
}
