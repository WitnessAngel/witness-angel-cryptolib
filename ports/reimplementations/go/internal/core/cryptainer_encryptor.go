// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Lifecycle of the cryptainer encryptor: steps 1 (creation), 2 (payload bytes) and 3 (finalization) of the encryptor
// specification, then serialization in the document format chosen at creation (design D11). Package flightbox wraps
// these types into the public API.

import (
	"crypto/fips140"
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// maximumPayloadProcessingSliceSize bounds the slice size, so that the scratch sizes cannot overflow an int on
// 32-bit platforms.
const maximumPayloadProcessingSliceSize = 1 << 30

// EncryptorOptions are the options of a cryptainer creation; the zero value gives an inline Extended JSON
// cryptainer without metadata, with the system hooks and the default slice size.
type EncryptorOptions struct {
	Format common.DocumentFormat
	// nil or a map[string]any of the native metadata types
	Metadata any
	// nil: inline payload ciphertext; otherwise the offloaded payload ciphertext is streamed to it
	PayloadSink io.Writer
	// nil: common.SystemHooks
	Hooks common.PlatformHooks
	// 0: DefaultPayloadProcessingSliceSize; otherwise a multiple of 16, at least 16 and at most 2^30
	PayloadProcessingSliceSize int
	// 0: unlimited; otherwise the largest inline payload ciphertext, beyond which the out-of-memory error is returned
	MaxInlineCiphertextSize int
}

type encryptorState int

const (
	encryptorStarted encryptorState = iota
	encryptorFinalized
	encryptorFailed
	encryptorClosed
)

// Encryptor creates one cryptainer from a device profile. It is not safe for concurrent use.
type Encryptor struct {
	format     common.DocumentFormat
	cryptainer *encoding.Value
	// Of the payload cipher layers, in order: their symkeys only live in the cipher streams
	payloadCipherAlgos []primitives.SymmetricCipherAlgo
	pipeline           *payloadEncryptionPipeline
	output             payloadCiphertextOutput
	// nil for an offloaded cryptainer
	inlineCiphertext *inlineCiphertextBuffer
	// Allocated by the first ReadFrom
	readBlock []byte
	state     encryptorState
}

// FinishedCryptainer is a cryptainer in FINISHED state, ready to be written.
type FinishedCryptainer struct {
	format     common.DocumentFormat
	cryptainer *encoding.Value
}

func wrongState() error { return common.NewError(common.ErrWrongState) }

// convertCryptainerMetadata converts the metadata of the options. Metadata goes at depth 2 of cryptainers and key
// structs: one level less than the CBOR nesting limit. A nil map[string]any is no metadata (null), as an untyped
// nil; nested nil maps, slices and byte slices are empty containers.
func convertCryptainerMetadata(metadata any, limits common.EncryptorLimits) (*encoding.Value, error) {
	if metadata == nil {
		return nil, nil
	}
	typed, isMap := metadata.(map[string]any)
	if !isMap {
		return nil, common.NewError(common.ErrInvalidProfile)
	}
	if typed == nil {
		return nil, nil
	}
	return encoding.ConvertNativeMetadata(typed, limits.MaxCBORNestingDepth()-1)
}

func checkOptions(options *EncryptorOptions) (sliceSize int, err error) {
	sliceSize = options.PayloadProcessingSliceSize
	if sliceSize == 0 {
		sliceSize = DefaultPayloadProcessingSliceSize
	}
	if !options.Format.Valid() || sliceSize < primitives.AESBlockSize || sliceSize%primitives.AESBlockSize != 0 ||
		sliceSize > maximumPayloadProcessingSliceSize || options.MaxInlineCiphertextSize < 0 {
		return 0, common.NewError(common.ErrInvalidArgument)
	}
	return sliceSize, nil
}

// NewEncryptor is step 1: every random draw of the cryptainer happens here. Errors, all before any draw: the
// invalid-argument error for invalid options, the unsupported-feature error in FIPS 140-only mode, the errors of
// the metadata conversion; then those of the hooks and of the primitives.
func NewEncryptor(deviceProfile *DeviceProfile, options EncryptorOptions) (*Encryptor, error) {
	if deviceProfile == nil {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	sliceSize, err := checkOptions(&options)
	if err != nil {
		return nil, err
	}
	// Design D12: ChaCha20, Poly1305, EAX, OAEP, raw RSA, Shamir and the derandomized ML-KEM are not approved
	if fips140.Enforced() {
		return nil, common.NewError(common.ErrUnsupportedFeature)
	}
	cryptainerMetadata, err := convertCryptainerMetadata(options.Metadata, deviceProfile.Limits())
	if err != nil {
		return nil, err
	}
	hooks := options.Hooks
	if hooks == nil {
		hooks = common.SystemHooks{}
	}
	encryptor := &Encryptor{format: options.Format}
	if options.PayloadSink != nil {
		encryptor.output = offloadedCiphertextWriter{sink: options.PayloadSink}
	} else {
		encryptor.inlineCiphertext = &inlineCiphertextBuffer{maximumSize: options.MaxInlineCiphertextSize}
		encryptor.output = encryptor.inlineCiphertext
	}
	runWithSecretErasure(func() {
		err = encryptor.start(hooks, deviceProfile, cryptainerMetadata, sliceSize)
	})
	if err != nil {
		return nil, err
	}
	return encryptor, nil
}

func (encryptor *Encryptor) start(hooks common.PlatformHooks, deviceProfile *DeviceProfile,
	cryptainerMetadata *encoding.Value, sliceSize int) error {
	base, err := generateCryptainerBase(hooks, deviceProfile, cryptainerMetadata, encryptor.format,
		encryptor.inlineCiphertext == nil)
	if err != nil {
		return err
	}
	// The payload symkeys are wiped here: the cipher streams hold what they need of them
	defer base.wipe()
	pipeline, err := startPayloadEncryptionPipeline(base.payloadSymkeys, sliceSize)
	if err != nil {
		return err
	}
	encryptor.cryptainer = base.cryptainer
	encryptor.pipeline = pipeline
	encryptor.payloadCipherAlgos = make([]primitives.SymmetricCipherAlgo, len(base.payloadSymkeys))
	for index, payloadSymkey := range base.payloadSymkeys {
		encryptor.payloadCipherAlgos[index] = payloadSymkey.CipherAlgo
	}
	return nil
}

// fail marks the encryptor failed and wipes its secrets and the whole read block (a failed read or encryption may
// leave plaintext of earlier and longer reads beyond the last read length), returning err.
func (encryptor *Encryptor) fail(err error) error {
	encryptor.state = encryptorFailed
	encryptor.pipeline.wipe()
	clear(encryptor.readBlock)
	return err
}

// Write is step 2: it encrypts the next bytes of the payload, of any length, the ciphertext available so far going
// to the payload sink of an offloaded cryptainer before it returns. Errors: the sink-write-failure error wrapping
// the error of the sink, the out-of-memory error beyond MaxInlineCiphertextSize, and the wrong-state error after
// finalization, closing or any failure.
func (encryptor *Encryptor) Write(p []byte) (int, error) {
	if encryptor.state != encryptorStarted {
		return 0, wrongState()
	}
	if err := encryptor.pipeline.encryptChunk(p, encryptor.output); err != nil {
		return 0, encryptor.fail(err)
	}
	return len(p), nil
}

// ReadFrom is step 2 for the whole content of reader, read in slices. An error of the reader fails the encryptor,
// and is returned as is; other errors are those of Write.
func (encryptor *Encryptor) ReadFrom(reader io.Reader) (int64, error) {
	if encryptor.state != encryptorStarted {
		return 0, wrongState()
	}
	if encryptor.readBlock == nil {
		encryptor.readBlock = make([]byte, encryptor.pipeline.sliceSize)
	}
	var total int64
	for {
		readLength, readErr := reader.Read(encryptor.readBlock)
		if readLength > 0 {
			if err := encryptor.pipeline.encryptChunk(encryptor.readBlock[:readLength], encryptor.output); err != nil {
				return total, encryptor.fail(err) // Which clears the whole read block
			}
			total += int64(readLength)
		}
		if readErr == io.EOF {
			clear(encryptor.readBlock)
			return total, nil
		}
		if readErr != nil {
			return total, encryptor.fail(readErr)
		}
	}
}

// FinalizeCryptainer ends step 2 and runs step 3: it flushes the cipher streams, stores the payload MACs and the inline
// ciphertext if any, and returns the finished cryptainer. The encryptor cannot be used afterwards; its secrets are
// wiped in any case.
func (encryptor *Encryptor) FinalizeCryptainer() (*FinishedCryptainer, error) {
	if encryptor.state != encryptorStarted {
		return nil, wrongState()
	}
	var err error
	runWithSecretErasure(func() {
		err = encryptor.finalize()
	})
	if err != nil {
		return nil, encryptor.fail(err)
	}
	encryptor.state = encryptorFinalized
	encryptor.pipeline.wipe()
	finished := &FinishedCryptainer{format: encryptor.format, cryptainer: encryptor.cryptainer}
	encryptor.cryptainer = nil
	encryptor.inlineCiphertext = nil
	return finished, nil
}

func (encryptor *Encryptor) finalize() error {
	if err := encryptor.pipeline.finalize(encryptor.output); err != nil {
		return err
	}
	tags := make([]*[primitives.AEADTagSize]byte, len(encryptor.pipeline.nodes))
	for index := range encryptor.pipeline.nodes {
		tags[index] = encryptor.pipeline.nodes[index].tag
	}
	var inlineCiphertext []byte
	if encryptor.inlineCiphertext != nil {
		inlineCiphertext = encryptor.inlineCiphertext.ciphertext
	}
	return addAuthenticationData(encryptor.cryptainer, encryptor.payloadCipherAlgos, tags, inlineCiphertext,
		encryptor.inlineCiphertext != nil)
}

// Close wipes the secrets of the encryptor, which cannot be used afterwards. It is idempotent, harmless after
// FinalizeCryptainer, and always returns nil.
func (encryptor *Encryptor) Close() error {
	if encryptor.state == encryptorStarted {
		encryptor.state = encryptorClosed
	}
	encryptor.pipeline.wipe()
	clear(encryptor.readBlock)
	return nil
}

// countingWriter counts the bytes written through it, for io.WriterTo.
type countingWriter struct {
	writer  io.Writer
	written int64
}

func (writer *countingWriter) Write(p []byte) (int, error) {
	written, err := writer.writer.Write(p)
	writer.written += int64(written)
	return written, err
}

// WriteTo writes the cryptainer to writer, in the document format chosen at creation, and returns the number of
// bytes written. Errors: the sink-write-failure error wrapping the error of the writer.
func (finished *FinishedCryptainer) WriteTo(writer io.Writer) (int64, error) {
	counter := &countingWriter{writer: writer}
	err := encoding.WriteDocument(finished.cryptainer, finished.format, counter)
	return counter.written, err
}

// DocumentFormat returns the document format of the cryptainer.
func (finished *FinishedCryptainer) DocumentFormat() common.DocumentFormat {
	return finished.format
}

// Tree returns the cryptainer tree, which the caller must not modify.
func (finished *FinishedCryptainer) Tree() *encoding.Value {
	return finished.cryptainer
}
