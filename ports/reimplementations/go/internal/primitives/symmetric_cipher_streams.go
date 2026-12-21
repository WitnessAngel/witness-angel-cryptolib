// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// Streaming encryption with the three symmetric ciphers (spec section 3.4), and their one-shot cipherdicts.

import (
	"crypto/aes"
	"crypto/cipher"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
)

func invalidArgument() error { return common.NewError(common.ErrInvalidArgument) }
func wrongState() error      { return common.NewError(common.ErrWrongState) }
func internalError() error   { return common.NewError(common.ErrInternalError) }
func cryptoBackendFailure(cause error) error {
	return common.WrapError(common.ErrCryptoBackendFailure, cause)
}

// PKCS7PaddingLength is the number of padding bytes after dataLength bytes of data: 1 to 16.
func PKCS7PaddingLength(dataLength uint64) int {
	return AESBlockSize - int(dataLength%AESBlockSize)
}

func pkcs7PadFinalBlock(block *[AESBlockSize]byte, dataLengthInBlock int) {
	paddingLength := AESBlockSize - dataLengthInBlock%AESBlockSize
	for index := AESBlockSize - paddingLength; index < AESBlockSize; index++ {
		block[index] = byte(paddingLength)
	}
}

// aesCBCStream is AES-256-CBC with a pending partial block; PKCS#7 padding is applied by finish.
type aesCBCStream struct {
	mode          cipher.BlockMode
	pendingBlock  [AESBlockSize]byte
	pendingLength int
	finished      bool
}

func (stream *aesCBCStream) encrypt(input, output []byte) int {
	outputLength := 0
	if stream.pendingLength > 0 {
		fillLength := copy(stream.pendingBlock[stream.pendingLength:], input)
		stream.pendingLength += fillLength
		input = input[fillLength:]
		if stream.pendingLength < AESBlockSize {
			return 0
		}
		stream.mode.CryptBlocks(output[:AESBlockSize], stream.pendingBlock[:])
		stream.pendingLength = 0
		outputLength = AESBlockSize
	}
	bulkLength := (len(input) / AESBlockSize) * AESBlockSize
	if bulkLength > 0 {
		stream.mode.CryptBlocks(output[outputLength:outputLength+bulkLength], input[:bulkLength])
	}
	outputLength += bulkLength
	stream.pendingLength = copy(stream.pendingBlock[:], input[bulkLength:])
	return outputLength
}

// SymmetricCipherStream encrypts a message given in pieces with a symkey. Encrypt writes to output, which must hold
// the whole blocks completed (at most len(input) + 15 bytes), and returns the length written (AES-CBC keeps a partial
// block pending); Finish writes the final padded block of AES-CBC (16 bytes) or returns the tag of an AEAD.
type SymmetricCipherStream struct {
	algo     SymmetricCipherAlgo
	cbc      *aesCBCStream
	eax      *aesEAXEncryption
	chacha   *chaCha20Poly1305Stream
	finished bool
}

// StartSymmetricCipherStream starts the encryption of a message with a symkey.
func StartSymmetricCipherStream(symkey *Symkey) (*SymmetricCipherStream, error) {
	stream := &SymmetricCipherStream{algo: symkey.CipherAlgo}
	switch symkey.CipherAlgo {
	case AESCBC:
		block, err := aes.NewCipher(symkey.Key[:])
		if err != nil {
			return nil, invalidArgument()
		}
		stream.cbc = &aesCBCStream{mode: cipher.NewCBCEncrypter(block, symkey.IVOrNonce())}
	case AESEAX:
		eax, err := newAESEAXEncryption(symkey.Key[:], symkey.IVOrNonce())
		if err != nil {
			return nil, err
		}
		stream.eax = eax
	case ChaCha20Poly1305:
		chacha, err := newChaCha20Poly1305Stream(symkey.Key[:], symkey.IVOrNonce(), nil)
		if err != nil {
			return nil, err
		}
		stream.chacha = chacha
	default:
		return nil, invalidArgument()
	}
	return stream, nil
}

// Encrypt encrypts input into output (at least len(input) + 15 bytes for AES-CBC, len(input) otherwise), returning
// the number of bytes written.
func (stream *SymmetricCipherStream) Encrypt(input, output []byte) (int, error) {
	if stream.finished {
		return 0, wrongState()
	}
	switch stream.algo {
	case AESCBC:
		// The whole blocks completed, counted without pendingLength + len(input), which could exceed the int maximum
		completedBlocks := len(input)/AESBlockSize + (stream.cbc.pendingLength+len(input)%AESBlockSize)/AESBlockSize
		if len(output)/AESBlockSize < completedBlocks {
			return 0, internalError()
		}
		return stream.cbc.encrypt(input, output), nil
	case AESEAX:
		if len(output) < len(input) {
			return 0, internalError()
		}
		return len(input), stream.eax.update(input, output)
	default:
		if len(output) < len(input) {
			return 0, internalError()
		}
		return len(input), stream.chacha.encrypt(input, output)
	}
}

// OutputLength returns the number of bytes that Encrypt outputs for inputLength bytes in the current state: as many
// for AES_EAX and CHACHA20_POLY1305, floor((r + n) / 16) * 16 for AES_CBC with r bytes pending; false on an overflow.
func (stream *SymmetricCipherStream) OutputLength(inputLength int) (int, bool) {
	if stream.algo == AESCBC {
		return cbcWholeBlockLength(stream.cbc.pendingLength, inputLength, 0)
	}
	return inputLength, inputLength >= 0
}

// FinalOutputLength returns the number of bytes that Encrypt of inputLength bytes then Finish output in the current
// state: as many for AES_EAX and CHACHA20_POLY1305, (floor((r + n) / 16) + 1) * 16 for AES_CBC with r bytes pending
// (PKCS#7 always adds a block); false on an overflow.
func (stream *SymmetricCipherStream) FinalOutputLength(inputLength int) (int, bool) {
	if stream.algo == AESCBC {
		return cbcWholeBlockLength(stream.cbc.pendingLength, inputLength, 1)
	}
	return inputLength, inputLength >= 0
}

// cbcWholeBlockLength is (floor((pendingLength + inputLength) / 16) + extraBlockCount) * 16, or false on an overflow.
func cbcWholeBlockLength(pendingLength, inputLength, extraBlockCount int) (int, bool) {
	length, fits := common.CheckedAdd(pendingLength, inputLength)
	if !fits {
		return 0, false
	}
	blockCount, fits := common.CheckedAdd(length/AESBlockSize, extraBlockCount)
	if !fits {
		return 0, false
	}
	return common.CheckedMul(blockCount, AESBlockSize)
}

// Finish ends the message: for AES-CBC, the padded final block is written to finalOutput and its length (16)
// returned; for the AEADs, nothing is written and the tag is returned.
func (stream *SymmetricCipherStream) Finish(finalOutput *[AESBlockSize]byte) (int, *[AEADTagSize]byte, error) {
	if stream.finished {
		return 0, nil, wrongState()
	}
	stream.finished = true
	switch stream.algo {
	case AESCBC:
		pkcs7PadFinalBlock(&stream.cbc.pendingBlock, stream.cbc.pendingLength)
		stream.cbc.mode.CryptBlocks(finalOutput[:], stream.cbc.pendingBlock[:])
		clear(stream.cbc.pendingBlock[:])
		stream.cbc.pendingLength = 0
		return AESBlockSize, nil, nil
	case AESEAX:
		tag, err := stream.eax.finish()
		if err != nil {
			return 0, nil, err
		}
		return 0, &tag, nil
	default:
		tag, err := stream.chacha.finish()
		if err != nil {
			return 0, nil, err
		}
		return 0, &tag, nil
	}
}

// Wipe clears what the stream owns (the states of the standard library and x/crypto cannot be cleared).
func (stream *SymmetricCipherStream) Wipe() {
	if stream == nil {
		return
	}
	stream.finished = true
	if stream.cbc != nil {
		clear(stream.cbc.pendingBlock[:])
	}
	if stream.eax != nil {
		stream.eax.wipe()
	}
	if stream.chacha != nil {
		stream.chacha.wipe()
	}
}

// PresetChaCha20Poly1305DataLength sets the byte count of a ChaCha20-Poly1305 stream, for the limit tests.
func (stream *SymmetricCipherStream) PresetChaCha20Poly1305DataLength(dataLength uint64) bool {
	if stream.chacha == nil {
		return false
	}
	stream.chacha.dataLength = dataLength
	return true
}

// SymmetricEncryptToCipherdict returns the one-shot cipherdict of plaintext: {"ciphertext"} for AES_CBC, plus
// "tag" for the AEADs.
func SymmetricEncryptToCipherdict(symkey *Symkey, plaintext []byte) (*encoding.Value, error) {
	capacity := len(plaintext)
	if symkey.CipherAlgo == AESCBC {
		var fits bool
		if capacity, fits = common.CheckedAdd(capacity, PKCS7PaddingLength(uint64(len(plaintext)))); !fits {
			return nil, invalidArgument()
		}
	}
	ciphertext := make([]byte, capacity)
	stream, err := StartSymmetricCipherStream(symkey)
	if err != nil {
		return nil, err
	}
	defer stream.Wipe()
	ciphertextLength, err := stream.Encrypt(plaintext, ciphertext)
	if err != nil {
		clear(ciphertext) // It may hold plaintext after a failure in the middle
		return nil, err
	}
	var finalOutput [AESBlockSize]byte
	finalLength, tag, err := stream.Finish(&finalOutput)
	if err != nil || ciphertextLength+finalLength != capacity {
		clear(ciphertext)
		if err == nil {
			err = internalError()
		}
		return nil, err
	}
	copy(ciphertext[ciphertextLength:], finalOutput[:finalLength])
	cipherdict := encoding.NewMap(encoding.MapEntry{Key: "ciphertext", Value: encoding.NewBytes(ciphertext)})
	if tag != nil {
		cipherdict.Set("tag", encoding.NewBytes(append([]byte(nil), tag[:]...)))
	}
	return encoding.NewMapValue(cipherdict), nil
}

// BuildPayloadMACs returns the payload_macs of a payload layer: {} for AES_CBC, {"tag": ...} for the AEADs.
func BuildPayloadMACs(algo SymmetricCipherAlgo, tag *[AEADTagSize]byte) (*encoding.Value, error) {
	payloadMACs := encoding.NewEmptyMapValue()
	switch {
	case algo.HasTag() && tag != nil:
		payloadMACs.Map.Set("tag", encoding.NewBytes(append([]byte(nil), tag[:]...)))
	case !algo.HasTag() && tag == nil:
	default:
		return nil, invalidArgument()
	}
	return payloadMACs, nil
}
