// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Helpers of the core tests: the device profile samples of ports/reimplementations/rust/test_vectors/, a test-only
// reader of the documents written (WA-CBOR through the sub-profile decoder, Extended JSON through encoding/json), paths
// in value trees, and the lengths of the structures serialized in key ciphertexts.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// samplesRootKeychainUID is the root keychain uid of the synthetic device profile samples.
var samplesRootKeychainUID = common.UUID{0x0d, 0x0d, 0x0d, 0x0d, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}

const rsaModulusLength = 256

var bothFormats = []common.DocumentFormat{common.FormatExtendedJSON, common.FormatCBOR}

var (
	loadedSamples     []testsupport.DeviceProfileSample
	loadedSamplesErr  error
	loadedSamplesOnce sync.Once
)

func deviceProfileSamples(t testing.TB) []testsupport.DeviceProfileSample {
	t.Helper()
	loadedSamplesOnce.Do(func() {
		loadedSamples, loadedSamplesErr = testsupport.LoadDeviceProfileSamples()
	})
	if loadedSamplesErr != nil {
		t.Fatal(loadedSamplesErr)
	}
	return loadedSamples
}

func sampleCBOR(t testing.TB, name string) []byte {
	t.Helper()
	for _, sample := range deviceProfileSamples(t) {
		if sample.Name == name {
			return sample.CBOR
		}
	}
	t.Fatalf("no device profile sample named %s", name)
	return nil
}

func loadSample(t testing.TB, name string) *DeviceProfile {
	t.Helper()
	profile, err := LoadDeviceProfile(sampleCBOR(t, name), common.DefaultEncryptorLimits())
	if err != nil {
		t.Fatalf("sample %s: %v", name, err)
	}
	return profile
}

func buildPayload(length int) []byte {
	payload := make([]byte, length)
	for index := range payload {
		payload[index] = byte(index*7 + 3)
	}
	return payload
}

// sampleMetadata is {"device_id": "fb-07", "sequence": 42}.
func sampleMetadata() map[string]any {
	return map[string]any{"device_id": "fb-07", "sequence": int64(42)}
}

func sampleMetadataValue(t testing.TB) *encoding.Value {
	t.Helper()
	value, err := encoding.ConvertNativeMetadata(sampleMetadata(), 63)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func newHooks(seed uint64) *testsupport.DeterministicHooks {
	return testsupport.NewDeterministicHooks(seed, testsupport.DefaultTime)
}

// readDocument reads a document written in format back into a value tree.
func readDocument(t testing.TB, format common.DocumentFormat, serialized []byte) *encoding.Value {
	t.Helper()
	if format == common.FormatCBOR {
		tree, err := encoding.DecodeWACBORSubprofileDocument(serialized, common.WACBORMaximumNestingDepth)
		if err != nil {
			t.Fatalf("unreadable WA-CBOR document: %v", err)
		}
		return tree
	}
	decoder := json.NewDecoder(bytes.NewReader(serialized))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		t.Fatalf("unreadable JSON document: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		t.Fatalf("trailing data after the JSON document")
	}
	return valueFromExtendedJSON(t, document)
}

func valueFromExtendedJSON(t testing.TB, document any) *encoding.Value {
	t.Helper()
	switch typed := document.(type) {
	case nil:
		return encoding.NewNull()
	case bool:
		return encoding.NewBool(typed)
	case json.Number:
		integer, err := strconv.ParseInt(string(typed), 10, 64)
		if err != nil {
			t.Fatalf("not an integer: %s", typed)
		}
		return encoding.NewInteger(integer)
	case string:
		return encoding.NewText(typed)
	case []any:
		items := make([]*encoding.Value, len(typed))
		for index, item := range typed {
			items[index] = valueFromExtendedJSON(t, item)
		}
		return encoding.NewArray(items...)
	case map[string]any:
		if binary, isBinary := typed["$binary"].(map[string]any); isBinary && len(typed) == 1 {
			decoded, err := base64.StdEncoding.DecodeString(binary["base64"].(string))
			if err != nil || len(binary) != 2 {
				t.Fatalf("invalid $binary: %v", binary)
			}
			switch binary["subType"] {
			case "00":
				return encoding.NewBytes(decoded)
			case "04":
				return encoding.NewUUID(common.UUID(decoded))
			}
			t.Fatalf("unexpected $binary subtype: %v", binary)
		}
		if uuidText, isUUID := typed["$uuid"].(string); isUUID && len(typed) == 1 {
			decoded, err := hex.DecodeString(uuidText)
			if err != nil || len(decoded) != common.UUIDSize {
				t.Fatalf("invalid $uuid: %s", uuidText)
			}
			return encoding.NewUUID(common.UUID(decoded))
		}
		m := encoding.NewMap()
		for key, value := range typed {
			m.Insert(key, valueFromExtendedJSON(t, value))
		}
		return encoding.NewMapValue(m)
	}
	t.Fatalf("unexpected JSON value %v", document)
	return nil
}

// getPath returns a value by its path, such as payload_cipher_layers[1].key_cipher_layers[0], or nil.
func getPath(root *encoding.Value, path string) *encoding.Value {
	node := root
	for _, step := range strings.Split(path, ".") {
		key, indices, _ := strings.Cut(step, "[")
		if key != "" {
			if node = node.Get(key); node == nil {
				return nil
			}
		}
		if indices == "" {
			continue
		}
		for _, index := range strings.Split(strings.TrimSuffix(indices, "]"), "][") {
			position, err := strconv.Atoi(index)
			if err != nil || node.Kind != encoding.KindArray || position >= len(node.Items) {
				return nil
			}
			node = node.Items[position]
		}
	}
	return node
}

func mustPath(t testing.TB, root *encoding.Value, path string) *encoding.Value {
	t.Helper()
	node := getPath(root, path)
	if node == nil {
		t.Fatalf("no %s", path)
	}
	return node
}

func textAt(t testing.TB, root *encoding.Value, path string) string {
	t.Helper()
	text, found := mustPath(t, root, path).TextOf()
	if !found {
		t.Fatalf("%s is not a text", path)
	}
	return text
}

func itemCount(t testing.TB, value *encoding.Value) int {
	t.Helper()
	switch value.Kind {
	case encoding.KindMap:
		return value.Map.Len()
	case encoding.KindArray:
		return len(value.Items)
	}
	t.Fatalf("not a map nor an array: %v", value.Kind)
	return 0
}

func bytesLength(t testing.TB, value *encoding.Value) int {
	t.Helper()
	if value.Kind != encoding.KindBytes {
		t.Fatalf("not a byte string: %v", value.Kind)
	}
	return len(value.Bytes)
}

// encryption is what an encryption gave: the cryptainer bytes, the tree read back from them, and the offloaded
// payload ciphertext (nil inline).
type encryption struct {
	cryptainerBytes     []byte
	cryptainer          *encoding.Value
	offloadedCiphertext []byte
}

type encryptionSettings struct {
	format      common.DocumentFormat
	metadata    any
	isOffloaded bool
	chunkLength int // 0: one write
	sliceSize   int // 0: the default
}

// encryptPayload encrypts payload in writes of chunkLength bytes, writes the cryptainer and reads it back.
func encryptPayload(t testing.TB, hooks common.PlatformHooks, profile *DeviceProfile, settings encryptionSettings,
	payload []byte) (*encryption, error) {
	t.Helper()
	var offloadedCiphertext bytes.Buffer
	options := EncryptorOptions{
		Format:                     settings.format,
		Metadata:                   settings.metadata,
		Hooks:                      hooks,
		PayloadProcessingSliceSize: settings.sliceSize,
	}
	if settings.isOffloaded {
		options.PayloadSink = &offloadedCiphertext
	}
	encryptor, err := NewEncryptor(profile, options)
	if err != nil {
		return nil, err
	}
	defer encryptor.Close()
	chunkLength := settings.chunkLength
	if chunkLength <= 0 {
		chunkLength = max(len(payload), 1)
	}
	for start := 0; start < len(payload); start += chunkLength {
		written, err := encryptor.Write(payload[start:min(start+chunkLength, len(payload))])
		if err != nil {
			return nil, err
		}
		if written != min(chunkLength, len(payload)-start) {
			t.Fatalf("Write returned %d", written)
		}
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		return nil, err
	}
	if finished.DocumentFormat() != settings.format {
		t.Fatalf("format %v", finished.DocumentFormat())
	}
	var cryptainerBytes bytes.Buffer
	written, err := finished.WriteTo(&cryptainerBytes)
	if err != nil {
		return nil, err
	}
	if written != int64(cryptainerBytes.Len()) {
		t.Fatalf("WriteTo returned %d for %d bytes", written, cryptainerBytes.Len())
	}
	cryptainer := readDocument(t, settings.format, cryptainerBytes.Bytes())
	if !cryptainer.Equal(finished.Tree()) {
		t.Fatalf("the cryptainer read back differs from the tree of the encryptor")
	}
	result := &encryption{cryptainerBytes: cryptainerBytes.Bytes(), cryptainer: cryptainer}
	if settings.isOffloaded {
		result.offloadedCiphertext = append([]byte{}, offloadedCiphertext.Bytes()...)
	}
	return result, nil
}

func mustEncryptPayload(t testing.TB, hooks common.PlatformHooks, profile *DeviceProfile,
	settings encryptionSettings, payload []byte) *encryption {
	t.Helper()
	result, err := encryptPayload(t, hooks, profile, settings, payload)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// Lengths of the structures serialized in key ciphertexts: they only depend on the lengths of their bytes

func symkeyLength(t testing.TB, format common.DocumentFormat, algo primitives.SymmetricCipherAlgo) int {
	t.Helper()
	symkey, valid := primitives.SymkeyFromParts(algo, make([]byte, 32), make([]byte, algo.IVOrNonceLength()))
	if !valid {
		t.Fatal("invalid symkey parts")
	}
	return symkey.Serialize(format).Len()
}

func keyStructLength(t testing.TB, format common.DocumentFormat, keyBytesLength int,
	metadata *encoding.Value) int {
	t.Helper()
	serialized, err := primitives.SerializeKeyStruct(format, make([]byte, keyBytesLength), metadata)
	if err != nil {
		t.Fatal(err)
	}
	return serialized.Len()
}

func shardLength(format common.DocumentFormat, shardIndex, shardBytesLength int) int {
	return serializeShard(format, shardIndex, make([]byte, shardBytesLength)).Len()
}

// rsaCipherdictLength is the length of S_F({"ciphertext_chunks": [bytes(256)] * ceil(plaintextLength / 60)}).
func rsaCipherdictLength(format common.DocumentFormat, plaintextLength int) int {
	chunks := make([]*encoding.Value, (plaintextLength+59)/60)
	for index := range chunks {
		chunks[index] = encoding.NewBytes(make([]byte, rsaModulusLength))
	}
	return len(encoding.SerializeToBytes(encoding.NewMapValue(encoding.NewMap(
		encoding.MapEntry{Key: "ciphertext_chunks", Value: encoding.NewArray(chunks...)})), format))
}

// checkAsymmetricCipherdict checks an asymmetric cipherdict read back from a key ciphertext, wrapping a key struct
// of keyBytesLength bytes.
func checkAsymmetricCipherdict(t testing.TB, format common.DocumentFormat, cipherdict *encoding.Value,
	cipherAlgo string, keyBytesLength int, metadata *encoding.Value) {
	t.Helper()
	keyStructLength := keyStructLength(t, format, keyBytesLength, metadata)
	if cipherAlgo == "RSA_OAEP" {
		if itemCount(t, cipherdict) != 1 {
			t.Fatalf("RSA cipherdict of %d fields", itemCount(t, cipherdict))
		}
		chunks := mustPath(t, cipherdict, "ciphertext_chunks")
		if itemCount(t, chunks) != (keyStructLength+59)/60 {
			t.Fatalf("%d chunks for a key struct of %d bytes", itemCount(t, chunks), keyStructLength)
		}
		for _, chunk := range chunks.Items {
			if bytesLength(t, chunk) != rsaModulusLength {
				t.Fatalf("chunk of %d bytes", bytesLength(t, chunk))
			}
		}
		return
	}
	if itemCount(t, cipherdict) != 2 {
		t.Fatalf("HPKE cipherdict of %d fields", itemCount(t, cipherdict))
	}
	kemCiphertextLength := 1088
	if cipherAlgo == "ECIES_X25519" {
		kemCiphertextLength = 32
	}
	if got := bytesLength(t, mustPath(t, cipherdict, "kem_ciphertext")); got != kemCiphertextLength {
		t.Fatalf("kem_ciphertext of %d bytes", got)
	}
	if got := bytesLength(t, mustPath(t, cipherdict, "ciphertext")); got != keyStructLength+16 {
		t.Fatalf("ciphertext of %d bytes for a key struct of %d", got, keyStructLength)
	}
}

func readKeyCiphertext(t testing.TB, format common.DocumentFormat, keyCiphertext *encoding.Value) *encoding.Value {
	t.Helper()
	return readDocument(t, format, keyCiphertext.Bytes)
}

func assertKind(t testing.TB, err error, kind common.ErrorKind, what string) {
	t.Helper()
	if common.KindOf(err) != kind {
		t.Fatalf("%s: got %v, expected %v", what, err, kind)
	}
}
