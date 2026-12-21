// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Lifecycle of the cryptainer encryptor: steps 1 (creation), 2 (payload bytes) and 3 (finalization) of the encryptor
// specification, then serialization in the document format chosen at creation (design D11). A flightbox file
// encryptor also writes the label, the head and the tail of the file (section 11.1 of the flightbox file format
// specification). Package flightbox wraps these types into the public API.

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
	// Non-nil (and PayloadSink nil): the cryptainer is streamed into a flightbox file written to it, in WA-CBOR
	// whatever Format (which must still be valid)
	FlightboxFileDestination FlightboxFileDestination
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
	// nil for an offloaded cryptainer or a flightbox file
	inlineCiphertext *inlineCiphertextBuffer
	// nil unless the cryptainer is streamed into a flightbox file
	flightboxFile *flightboxFileWriter
	// Allocated by the first ReadFrom
	readBlock []byte
	state     encryptorState
}

// FinishedCryptainer is a cryptainer in FINISHED state, ready to be written.
type FinishedCryptainer struct {
	format     common.DocumentFormat
	cryptainer *encoding.Value
	// The cryptainer is the tail of a flightbox file
	isFlightboxFile bool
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
	if !options.Format.Valid() || (options.PayloadSink != nil && options.FlightboxFileDestination != nil) ||
		sliceSize < primitives.AESBlockSize || sliceSize%primitives.AESBlockSize != 0 ||
		sliceSize > maximumPayloadProcessingSliceSize || options.MaxInlineCiphertextSize < 0 {
		return 0, common.NewError(common.ErrInvalidArgument)
	}
	return sliceSize, nil
}

// NewEncryptor is step 1: every random draw of the cryptainer happens here. Errors, all before any draw: the
// invalid-argument error for invalid options, the unsupported-feature error in FIPS 140-only mode, the errors of
// the metadata conversion; then those of the hooks and of the primitives. A flightbox file encryptor then checks
// the sizes of the head and the tail (the invalid-profile error, before anything is written), writes the label and
// the head to its destination and syncs it (the sink-write-failure error, no encryptor being returned).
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
	switch {
	case options.FlightboxFileDestination != nil:
		// Section 11.1: WA-CBOR documents and key ciphertexts, the random draws of an offloaded WA-CBOR encryptor
		encryptor.format = common.FormatCBOR
		encryptor.flightboxFile = &flightboxFileWriter{destination: options.FlightboxFileDestination}
	case options.PayloadSink != nil:
		encryptor.output = offloadedCiphertextWriter{sink: options.PayloadSink}
	default:
		encryptor.inlineCiphertext = &inlineCiphertextBuffer{maximumSize: options.MaxInlineCiphertextSize}
		encryptor.output = encryptor.inlineCiphertext
	}
	runWithSecretErasure(func() {
		err = encryptor.start(hooks, deviceProfile, cryptainerMetadata, sliceSize)
	})
	if err == nil && encryptor.flightboxFile != nil {
		err = encryptor.writeFlightboxFileHead()
	}
	if err != nil {
		encryptor.pipeline.wipe()
		return nil, err
	}
	return encryptor, nil
}

// writeFlightboxFileHead checks the sizes of the head and of the tail, then writes the label and the head, and
// syncs them (section 11.1).
func (encryptor *Encryptor) writeFlightboxFileHead() error {
	headSizeCounter := &byteCounter{}
	if err := encoding.WriteDocument(encryptor.cryptainer, encryptor.format, headSizeCounter); err != nil {
		return err
	}
	headSize := headSizeCounter.byteCount
	tailSize := flightboxFileTailSize(headSize, encryptor.payloadCipherAlgos)
	if headSize > MaximumFlightboxDocumentSize || tailSize > MaximumFlightboxDocumentSize {
		return common.NewError(common.ErrInvalidProfile)
	}
	if err := encryptor.flightboxFile.write(FlightboxFileLabel[:]); err != nil {
		return err
	}
	if err := encoding.WriteDocument(encryptor.cryptainer, encryptor.format, encryptor.flightboxFile); err != nil {
		return err
	}
	return encryptor.flightboxFile.sync()
}

func (encryptor *Encryptor) start(hooks common.PlatformHooks, deviceProfile *DeviceProfile,
	cryptainerMetadata *encoding.Value, sliceSize int) error {
	// A flightbox file holds documents with the offloaded marker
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

// IsFlightboxFile reports whether the cryptainer is streamed into a flightbox file.
func (encryptor *Encryptor) IsFlightboxFile() bool {
	return encryptor.flightboxFile != nil
}

// encryptChunk encrypts the next bytes of the payload: to the output, or as one chunk item of the flightbox file.
func (encryptor *Encryptor) encryptChunk(p []byte) error {
	if encryptor.flightboxFile != nil {
		return encryptor.pipeline.encryptChunkFramed(p, encryptor.flightboxFile)
	}
	return encryptor.pipeline.encryptChunk(p, encryptor.output)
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
// to the payload sink of an offloaded cryptainer before it returns, or to the destination of a flightbox file as
// one chunk item (none when there is no ciphertext). Errors: the sink-write-failure error wrapping
// the error of the sink, the out-of-memory error beyond MaxInlineCiphertextSize, and the wrong-state error after
// finalization, closing or any failure.
func (encryptor *Encryptor) Write(p []byte) (int, error) {
	if encryptor.state != encryptorStarted {
		return 0, wrongState()
	}
	if err := encryptor.encryptChunk(p); err != nil {
		return 0, encryptor.fail(err)
	}
	return len(p), nil
}

// ReadFrom is step 2 for the whole content of reader, read in slices: each read is encrypted as a Write of the
// bytes it gave (one chunk item of a flightbox file). An error of the reader fails the encryptor, and is returned as
// is; other errors are those of Write.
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
			if err := encryptor.encryptChunk(encryptor.readBlock[:readLength]); err != nil {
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
// ciphertext if any, and returns the finished cryptainer. A flightbox file encryptor writes the last chunk item, if
// any, then the tail, and syncs its destination. The encryptor cannot be used afterwards; its secrets are wiped in
// any case.
func (encryptor *Encryptor) FinalizeCryptainer() (*FinishedCryptainer, error) {
	if encryptor.state != encryptorStarted {
		return nil, wrongState()
	}
	var err error
	runWithSecretErasure(func() {
		err = encryptor.finalize()
	})
	if err == nil && encryptor.flightboxFile != nil {
		// The tail, whose size was checked at creation
		err = encoding.WriteDocument(encryptor.cryptainer, encryptor.format, encryptor.flightboxFile)
		if err == nil {
			err = encryptor.flightboxFile.sync()
		}
	}
	if err != nil {
		return nil, encryptor.fail(err)
	}
	encryptor.state = encryptorFinalized
	encryptor.pipeline.wipe()
	finished := &FinishedCryptainer{format: encryptor.format, cryptainer: encryptor.cryptainer,
		isFlightboxFile: encryptor.flightboxFile != nil}
	encryptor.cryptainer = nil
	encryptor.inlineCiphertext = nil
	return finished, nil
}

func (encryptor *Encryptor) finalize() error {
	var err error
	if encryptor.flightboxFile != nil {
		err = encryptor.pipeline.finalizeFramed(encryptor.flightboxFile)
	} else {
		err = encryptor.pipeline.finalize(encryptor.output)
	}
	if err != nil {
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
// FinalizeCryptainer, and always returns nil. It writes nothing: a flightbox file closed before its finalization has
// no tail.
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

// WriteTo writes the cryptainer to writer, in the document format chosen at creation (for a flightbox file, the
// bytes of its tail), and returns the number of bytes written. Errors: the sink-write-failure error wrapping the
// error of the writer.
func (finished *FinishedCryptainer) WriteTo(writer io.Writer) (int64, error) {
	counter := &countingWriter{writer: writer}
	err := encoding.WriteDocument(finished.cryptainer, finished.format, counter)
	return counter.written, err
}

// DocumentFormat returns the document format of the cryptainer.
func (finished *FinishedCryptainer) DocumentFormat() common.DocumentFormat {
	return finished.format
}

// IsFlightboxFile reports whether the cryptainer is the tail of a flightbox file.
func (finished *FinishedCryptainer) IsFlightboxFile() bool {
	return finished.isFlightboxFile
}

// Tree returns the cryptainer tree, which the caller must not modify.
func (finished *FinishedCryptainer) Tree() *encoding.Value {
	return finished.cryptainer
}
