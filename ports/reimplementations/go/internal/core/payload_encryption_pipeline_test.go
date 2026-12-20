// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// The payload pipeline of section 7.2 fed in chunks against the chained one-shot encryptions of section 7, the
// independence of cryptainers from chunking, slicing and location, and the allocations of steady-state writes.

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// encryptInOneShot chains one-shot encryptions: each layer encrypts the whole ciphertext of the previous one.
func encryptInOneShot(t *testing.T, symkeys []*primitives.Symkey, payload []byte) ([]byte, [][]byte) {
	t.Helper()
	data := payload
	var tags [][]byte
	for _, symkey := range symkeys {
		cipherdict, err := primitives.SymmetricEncryptToCipherdict(symkey, data)
		if err != nil {
			t.Fatal(err)
		}
		data = mustPath(t, cipherdict, "ciphertext").Bytes
		var tag []byte
		if tagValue := cipherdict.Get("tag"); tagValue != nil {
			tag = tagValue.Bytes
		}
		tags = append(tags, tag)
	}
	return data, tags
}

// encryptThroughPipeline feeds payload to a pipeline in chunks of chunkLength bytes (0: one chunk).
func encryptThroughPipeline(symkeys []*primitives.Symkey, payload []byte, chunkLength,
	sliceSize int) ([]byte, [][]byte, error) {
	pipeline, err := startPayloadEncryptionPipeline(symkeys, sliceSize)
	if err != nil {
		return nil, nil, err
	}
	defer pipeline.wipe()
	output := &inlineCiphertextBuffer{}
	if chunkLength <= 0 {
		chunkLength = max(len(payload), 1)
	}
	for start := 0; start < len(payload); start += chunkLength {
		if err := pipeline.encryptChunk(payload[start:min(start+chunkLength, len(payload))], output); err != nil {
			return nil, nil, err
		}
	}
	if err := pipeline.finalize(output); err != nil {
		return nil, nil, err
	}
	tags := make([][]byte, len(pipeline.nodes))
	for index, node := range pipeline.nodes {
		if node.tag != nil {
			tags[index] = node.tag[:]
		}
	}
	return output.ciphertext, tags, nil
}

func TestPayloadPipelineFedInChunksEqualsOneShotEncryptions(t *testing.T) {
	layerStacks := [][]primitives.SymmetricCipherAlgo{
		{primitives.AESCBC},
		{primitives.AESEAX},
		{primitives.ChaCha20Poly1305},
		{primitives.AESCBC, primitives.AESCBC},
		{primitives.AESEAX, primitives.AESCBC},
		{primitives.AESCBC, primitives.ChaCha20Poly1305},
		{primitives.AESCBC, primitives.AESEAX, primitives.ChaCha20Poly1305},
		{primitives.ChaCha20Poly1305, primitives.AESCBC, primitives.AESCBC},
		{primitives.AESCBC, primitives.AESCBC, primitives.AESCBC},
	}
	for _, layerStack := range layerStacks {
		symkeys := make([]*primitives.Symkey, len(layerStack))
		for index, algo := range layerStack {
			key := bytes.Repeat([]byte{0x10 + byte(index)}, 32)
			ivOrNonce := make([]byte, algo.IVOrNonceLength())
			for position := range ivOrNonce {
				ivOrNonce[position] = byte(position) ^ byte(index<<4)
			}
			symkeys[index], _ = primitives.SymkeyFromParts(algo, key, ivOrNonce)
		}
		for _, payloadLength := range []int{0, 1, 15, 16, 17, 31, 32, 33, 100, 4095, 4096, 4097, 10000} {
			payload := buildPayload(payloadLength)
			expectedCiphertext, expectedTags := encryptInOneShot(t, symkeys, payload)
			for _, cut := range []struct{ chunkLength, sliceSize int }{
				{1, 16}, {7, 16}, {15, 32}, {16, 16}, {17, 48}, {1000, 4096}, {4096, 4096}, {0, 4096}, {0, 16},
				{5000, 1024}, {4099, 64},
			} {
				if cut.chunkLength == 1 && payloadLength > 4097 {
					continue // Slow, and no different
				}
				ciphertext, tags, err := encryptThroughPipeline(symkeys, payload, cut.chunkLength, cut.sliceSize)
				if err != nil {
					t.Fatal(err)
				}
				context := fmt.Sprintf("%v, %d bytes in chunks of %d, slices of %d", layerStack, payloadLength,
					cut.chunkLength, cut.sliceSize)
				if !bytes.Equal(ciphertext, expectedCiphertext) {
					t.Fatalf("ciphertext of %s", context)
				}
				for index := range tags {
					if !bytes.Equal(tags[index], expectedTags[index]) || (tags[index] == nil) != (expectedTags[index] == nil) {
						t.Fatalf("tag %d of %s", index, context)
					}
				}
			}
		}
	}
	symkey, _ := primitives.SymkeyFromParts(primitives.AESCBC, make([]byte, 32), make([]byte, 16))
	for _, invalidSliceSize := range []int{-16, 0, 8, 15, 17, 24, 4095, maximumPayloadProcessingSliceSize + 16} {
		_, _, err := encryptThroughPipeline([]*primitives.Symkey{symkey}, []byte("abc"), 1, invalidSliceSize)
		assertKind(t, err, common.ErrInvalidArgument, fmt.Sprintf("slice size %d", invalidSliceSize))
	}
	_, err := startPayloadEncryptionPipeline(nil, 16)
	assertKind(t, err, common.ErrInternalError, "no layer")
}

// Through the encryptor: the way the payload is cut in writes, the slice size and the ciphertext location do not
// change a byte of the outputs.
func TestCryptainersDoNotDependOnChunkingSlicingNorLocation(t *testing.T) {
	for _, format := range bothFormats {
		for _, sampleName := range []string{"nested_all_layer_kinds", "minimal_rsa_authenticator",
			"corpus_2026_cbor_key_ciphertexts_02"} {
			profile := loadSample(t, sampleName)
			for _, payloadLength := range []int{0, 1, 16, 5000} {
				payload := buildPayload(payloadLength)
				encrypt := func(isOffloaded bool, chunkLength, sliceSize int) *encryption {
					return mustEncryptPayload(t, newHooks(75), profile, encryptionSettings{format: format,
						isOffloaded: isOffloaded, chunkLength: chunkLength, sliceSize: sliceSize}, payload)
				}
				reference := encrypt(false, 0, 4096)
				inlineCiphertext := mustPath(t, reference.cryptainer, "payload_ciphertext_struct.ciphertext_value")
				offloadedReference := encrypt(true, 0, 4096)
				if !bytes.Equal(offloadedReference.offloadedCiphertext, inlineCiphertext.Bytes) {
					t.Fatal("inline and offloaded ciphertexts differ")
				}
				// The scenario "Chunking does not change the output": writes of 1, 15, 16, 17 and 4099 bytes
				for _, cut := range []struct{ chunkLength, sliceSize int }{
					{1, 16}, {15, 0}, {16, 0}, {17, 16}, {4099, 0}, {1000, 64}, {4096, 4096}, {3, 65536},
				} {
					inline := encrypt(false, cut.chunkLength, cut.sliceSize)
					if !bytes.Equal(inline.cryptainerBytes, reference.cryptainerBytes) {
						t.Fatalf("%s: inline, writes of %d", sampleName, cut.chunkLength)
					}
					offloaded := encrypt(true, cut.chunkLength, cut.sliceSize)
					if !bytes.Equal(offloaded.cryptainerBytes, offloadedReference.cryptainerBytes) ||
						!bytes.Equal(offloaded.offloadedCiphertext, offloadedReference.offloadedCiphertext) {
						t.Fatalf("%s: offloaded, writes of %d", sampleName, cut.chunkLength)
					}
				}
				// Apart from the payload ciphertext struct, both locations give the same cryptainer
				inlineTree, offloadedTree := reference.cryptainer.Clone(), offloadedReference.cryptainer.Clone()
				inlineTree.Map.Remove("payload_ciphertext_struct")
				offloadedTree.Map.Remove("payload_ciphertext_struct")
				if !inlineTree.Equal(offloadedTree) {
					t.Fatal("inline and offloaded cryptainers differ")
				}
			}
		}
	}
}

// ReadFrom gives the same bytes as Write, whatever the reads return.
func TestReadFromEqualsWrite(t *testing.T) {
	profile := loadSample(t, "nested_all_layer_kinds")
	payload := buildPayload(10001)
	reference := mustEncryptPayload(t, newHooks(76), profile, encryptionSettings{format: common.FormatCBOR},
		payload)
	for _, reader := range []io.Reader{bytes.NewReader(payload), io.MultiReader(bytes.NewReader(payload[:5]),
		bytes.NewReader(payload[5:4100]), bytes.NewReader(payload[4100:])), &oneByteReader{payload: payload}} {
		encryptor, err := NewEncryptor(profile, EncryptorOptions{Format: common.FormatCBOR, Hooks: newHooks(76)})
		if err != nil {
			t.Fatal(err)
		}
		readLength, err := encryptor.ReadFrom(reader)
		if err != nil || readLength != int64(len(payload)) {
			t.Fatalf("ReadFrom: %d, %v", readLength, err)
		}
		finished, err := encryptor.FinalizeCryptainer()
		if err != nil {
			t.Fatal(err)
		}
		var cryptainerBytes bytes.Buffer
		if _, err := finished.WriteTo(&cryptainerBytes); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cryptainerBytes.Bytes(), reference.cryptainerBytes) {
			t.Fatal("ReadFrom and Write differ")
		}
		if !bytes.Equal(encryptor.readBlock, make([]byte, len(encryptor.readBlock))) {
			t.Fatal("the read block was not cleared")
		}
	}
	// io.Copy uses ReadFrom
	encryptor, _ := NewEncryptor(profile, EncryptorOptions{Hooks: newHooks(76)})
	if _, err := io.Copy(encryptor, &oneByteReader{payload: payload[:100]}); err != nil || encryptor.readBlock == nil {
		t.Fatalf("io.Copy: %v", err)
	}
}

type oneByteReader struct {
	payload []byte
}

func (reader *oneByteReader) Read(p []byte) (int, error) {
	if len(reader.payload) == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = reader.payload[0]
	reader.payload = reader.payload[1:]
	return 1, nil
}

// Steady-state writes of an offloaded cryptainer allocate nothing (design D11).
func TestWritesAllocateNothing(t *testing.T) {
	chunk := buildPayload(4096)
	for _, sampleName := range []string{"nested_all_layer_kinds", "minimal_rsa_authenticator"} {
		for _, sliceSize := range []int{16, 4096, 65536} {
			encryptor, err := NewEncryptor(loadSample(t, sampleName), EncryptorOptions{Hooks: newHooks(77),
				PayloadSink: io.Discard, PayloadProcessingSliceSize: sliceSize})
			if err != nil {
				t.Fatal(err)
			}
			allocations := testing.AllocsPerRun(100, func() {
				if _, err := encryptor.Write(chunk); err != nil {
					t.Fatal(err)
				}
			})
			if allocations != 0 {
				t.Fatalf("%s, slices of %d: %v allocations per 4 KiB write", sampleName, sliceSize, allocations)
			}
			encryptor.Close()
		}
	}
}
