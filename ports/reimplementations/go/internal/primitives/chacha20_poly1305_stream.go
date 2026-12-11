// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// ChaCha20-Poly1305 (RFC 8439), streaming, composed from golang.org/x/crypto/chacha20 and poly1305 (design D8): the
// Poly1305 key is the first half of the keystream block of counter 0, data starts at counter 1, ciphertext bytes are
// authenticated as they are produced, and the lengths are 64-bit on every platform. One message may hold at most
// (2^32 - 1) * 64 bytes; beyond, the invalid-argument error is returned before x/crypto would panic on its counter.
//
// poly1305 is deprecated for general use: this file is the one-time-key composition it is meant for.

import (
	"encoding/binary"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/poly1305" //nolint:staticcheck // the building block of ChaCha20-Poly1305, used as such

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// ChaCha20Poly1305MaximumDataLength is the largest message of one key and nonce.
const ChaCha20Poly1305MaximumDataLength uint64 = 0xFFFFFFFF * 64

const poly1305BlockSize = 16

type chaCha20Poly1305Stream struct {
	cipher               *chacha20.Cipher
	mac                  *poly1305.MAC
	associatedDataLength uint64
	dataLength           uint64
	finished             bool
}

func newChaCha20Poly1305Stream(key, nonce, associatedData []byte) (*chaCha20Poly1305Stream, error) {
	if len(key) != ChaCha20Poly1305KeySize || len(nonce) != ChaCha20Poly1305NonceSize {
		return nil, invalidArgument()
	}
	streamCipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, cryptoBackendFailure(err)
	}
	var firstBlock [64]byte
	streamCipher.XORKeyStream(firstBlock[:], firstBlock[:])
	var macKey [32]byte
	copy(macKey[:], firstBlock[:32])
	clear(firstBlock[:])
	streamCipher.SetCounter(1)
	stream := &chaCha20Poly1305Stream{
		cipher:               streamCipher,
		mac:                  poly1305.New(&macKey),
		associatedDataLength: uint64(len(associatedData)),
	}
	clear(macKey[:])
	stream.mac.Write(associatedData)
	stream.padToBlock(uint64(len(associatedData)))
	return stream, nil
}

func (stream *chaCha20Poly1305Stream) padToBlock(length uint64) {
	var zeros [poly1305BlockSize]byte
	if rest := length % poly1305BlockSize; rest != 0 {
		stream.mac.Write(zeros[:poly1305BlockSize-rest])
	}
}

func (stream *chaCha20Poly1305Stream) encrypt(input, output []byte) error {
	if stream.finished {
		return wrongState()
	}
	if len(output) < len(input) || stream.dataLength > ChaCha20Poly1305MaximumDataLength ||
		uint64(len(input)) > ChaCha20Poly1305MaximumDataLength-stream.dataLength {
		return invalidArgument()
	}
	stream.cipher.XORKeyStream(output[:len(input)], input)
	stream.dataLength += uint64(len(input))
	stream.mac.Write(output[:len(input)])
	return nil
}

func (stream *chaCha20Poly1305Stream) finish() ([AEADTagSize]byte, error) {
	var tag [AEADTagSize]byte
	if stream.finished {
		return tag, wrongState()
	}
	stream.finished = true
	stream.padToBlock(stream.dataLength)
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], stream.associatedDataLength)
	binary.LittleEndian.PutUint64(lengths[8:], stream.dataLength)
	stream.mac.Write(lengths[:])
	stream.mac.Sum(tag[:0])
	return tag, nil
}

func (stream *chaCha20Poly1305Stream) wipe() {
	stream.finished = true
}

// ChaCha20Poly1305Seal returns ciphertext || tag of plaintext with one update, for HPKE and the tests.
func ChaCha20Poly1305Seal(key, nonce, associatedData, plaintext []byte) ([]byte, error) {
	stream, err := newChaCha20Poly1305Stream(key, nonce, associatedData)
	if err != nil {
		return nil, err
	}
	sealedLength, fits := common.CheckedAdd(len(plaintext), AEADTagSize)
	if !fits {
		return nil, invalidArgument()
	}
	sealed := make([]byte, sealedLength)
	if err := stream.encrypt(plaintext, sealed); err != nil {
		clear(sealed)
		return nil, err
	}
	tag, err := stream.finish()
	if err != nil {
		clear(sealed)
		return nil, err
	}
	copy(sealed[len(plaintext):], tag[:])
	return sealed, nil
}
