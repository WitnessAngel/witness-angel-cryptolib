// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// Section 7.2 of the encryptor specification: payload chunks go through one cipher stream per payload cipher layer,
// in internal slices that bound memory use. The CBC remainder of each node lives in its symmetric cipher stream,
// which outputs whole blocks only; AES_EAX and CHACHA20_POLY1305 output as many bytes as they get.
//
// Scratch sizes: with S the slice size (a multiple of 16) and n nodes, a node receives at most S + 15 * n bytes per
// slice and writes at most its input length + 15 bytes. At finalization, the bytes pending for a node are at most 16
// per previous node, and it outputs at most them + 15, then its final block of 16 bytes. Two blocks of S + 16 * n
// bytes, used alternately as input and output, therefore suffice.

import (
	"io"
	"math"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
)

// DefaultPayloadProcessingSliceSize is the default size of processing slices.
const DefaultPayloadProcessingSliceSize = 4096

// payloadCiphertextOutput receives the payload ciphertext: the inline buffer or the offloaded writer.
type payloadCiphertextOutput interface {
	write(p []byte) error
}

// inlineCiphertextBuffer accumulates the payload ciphertext of an inline cryptainer, up to an optional size.
type inlineCiphertextBuffer struct {
	ciphertext []byte
	// 0: unlimited
	maximumSize int
}

func (buffer *inlineCiphertextBuffer) write(p []byte) error {
	maximumSize := buffer.maximumSize
	if maximumSize == 0 {
		maximumSize = math.MaxInt // A larger buffer is not addressable (32-bit platforms)
	}
	if len(p) > maximumSize-len(buffer.ciphertext) {
		return common.NewError(common.ErrOutOfMemory)
	}
	buffer.ciphertext = append(buffer.ciphertext, p...)
	return nil
}

// offloadedCiphertextWriter streams the payload ciphertext to the writer of the caller.
type offloadedCiphertextWriter struct {
	sink io.Writer
}

func (writer offloadedCiphertextWriter) write(p []byte) error {
	written, err := writer.sink.Write(p)
	if err == nil && written != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return common.WrapError(common.ErrSinkWriteFailure, err)
	}
	return nil
}

type pipelineNode struct {
	stream *primitives.SymmetricCipherStream
	// Set at finalization, nil for AES_CBC
	tag *[primitives.AEADTagSize]byte
}

type payloadEncryptionPipeline struct {
	nodes     []pipelineNode
	sliceSize int
	// Intermediate ciphertexts, wiped by wipe
	firstScratchBlock  []byte
	secondScratchBlock []byte
	// The output of the content of the current chunk of a flightbox file
	chunkContent chunkContentOutput
}

// startPayloadEncryptionPipeline starts one cipher stream per payload symkey, in layer order. sliceSize must be a
// multiple of 16, at least 16 (the invalid-argument error otherwise).
func startPayloadEncryptionPipeline(payloadSymkeys []*primitives.Symkey,
	sliceSize int) (*payloadEncryptionPipeline, error) {
	if len(payloadSymkeys) == 0 {
		return nil, common.NewError(common.ErrInternalError)
	}
	if sliceSize < primitives.AESBlockSize || sliceSize%primitives.AESBlockSize != 0 ||
		sliceSize > maximumPayloadProcessingSliceSize {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	scratchBlockSize, fits := common.CheckedMul(len(payloadSymkeys), primitives.AESBlockSize)
	if fits {
		scratchBlockSize, fits = common.CheckedAdd(sliceSize, scratchBlockSize)
	}
	if !fits {
		return nil, common.NewError(common.ErrInvalidArgument)
	}
	pipeline := &payloadEncryptionPipeline{
		nodes:              make([]pipelineNode, 0, len(payloadSymkeys)),
		sliceSize:          sliceSize,
		firstScratchBlock:  make([]byte, scratchBlockSize),
		secondScratchBlock: make([]byte, scratchBlockSize),
	}
	for _, payloadSymkey := range payloadSymkeys {
		stream, err := primitives.StartSymmetricCipherStream(payloadSymkey)
		if err != nil {
			pipeline.wipe()
			return nil, err
		}
		pipeline.nodes = append(pipeline.nodes, pipelineNode{stream: stream})
	}
	return pipeline, nil
}

// encryptSlice passes one slice through every node, then to the output.
func (pipeline *payloadEncryptionPipeline) encryptSlice(slice []byte, output payloadCiphertextOutput) error {
	inputBlock, outputBlock := pipeline.firstScratchBlock, pipeline.secondScratchBlock
	length := len(slice)
	for nodeIndex := range pipeline.nodes {
		if length == 0 {
			return nil // An AES_CBC node kept everything in its remainder: nothing to pass on
		}
		input := slice
		if nodeIndex > 0 {
			inputBlock, outputBlock = outputBlock, inputBlock
			input = inputBlock[:length]
		}
		var err error
		if length, err = pipeline.nodes[nodeIndex].stream.Encrypt(input, outputBlock); err != nil {
			return err
		}
	}
	if length == 0 {
		return nil
	}
	return output.write(outputBlock[:length])
}

// encryptChunk is step 2: a payload chunk of any length, the ciphertext available so far going to output.
func (pipeline *payloadEncryptionPipeline) encryptChunk(chunk []byte, output payloadCiphertextOutput) error {
	for len(chunk) > 0 {
		slice := chunk[:min(len(chunk), pipeline.sliceSize)]
		if err := pipeline.encryptSlice(slice, output); err != nil {
			return err
		}
		chunk = chunk[len(slice):]
	}
	return nil
}

// chunkOutputLength is the length of the ciphertext that encryptChunk outputs for a chunk of chunkLength bytes, the
// output of each node being the input of the next one (section 11.1 of the flightbox file format specification).
// The whole call counts, not its slices: the output of a node over the call only depends on its state before the
// call and on its whole input.
func (pipeline *payloadEncryptionPipeline) chunkOutputLength(chunkLength int) (int, error) {
	length := chunkLength
	for nodeIndex := range pipeline.nodes {
		var fits bool
		if length, fits = pipeline.nodes[nodeIndex].stream.OutputLength(length); !fits {
			return 0, common.NewError(common.ErrInvalidArgument)
		}
	}
	return length, nil
}

// finalOutputLength is the length of the ciphertext that finalize outputs.
func (pipeline *payloadEncryptionPipeline) finalOutputLength() (int, error) {
	length := 0
	for nodeIndex := range pipeline.nodes {
		var fits bool
		if length, fits = pipeline.nodes[nodeIndex].stream.FinalOutputLength(length); !fits {
			return 0, common.NewError(common.ErrInvalidArgument)
		}
	}
	return length, nil
}

// startChunkContent returns the output of the content of a chunk of announcedLength bytes, reused from call to call
// so that steady-state writes allocate nothing.
func (pipeline *payloadEncryptionPipeline) startChunkContent(writer *flightboxFileWriter,
	announcedLength int) *chunkContentOutput {
	pipeline.chunkContent = chunkContentOutput{writer: writer, remainingLength: announcedLength}
	return &pipeline.chunkContent
}

// encryptChunkFramed is step 2 of a flightbox file: the ciphertext of the chunk goes to writer as one chunk item,
// header first, or nothing when there is none. The slices are streamed without a buffer of the chunk size, and the
// bytes written are checked against the length announced.
func (pipeline *payloadEncryptionPipeline) encryptChunkFramed(chunk []byte, writer *flightboxFileWriter) error {
	outputLength, err := pipeline.chunkOutputLength(len(chunk))
	if err != nil {
		return err
	}
	if err := writeChunkHeader(writer, outputLength); err != nil {
		return err
	}
	content := pipeline.startChunkContent(writer, outputLength)
	return content.checkComplete(pipeline.encryptChunk(chunk, content))
}

// finalizeFramed ends step 2 of a flightbox file: as finalize, the last ciphertext going to writer as one chunk
// item.
func (pipeline *payloadEncryptionPipeline) finalizeFramed(writer *flightboxFileWriter) error {
	outputLength, err := pipeline.finalOutputLength()
	if err != nil {
		return err
	}
	if err := writeChunkHeader(writer, outputLength); err != nil {
		return err
	}
	content := pipeline.startChunkContent(writer, outputLength)
	return content.checkComplete(pipeline.finalize(content))
}

// finalize ends step 2: pending = b""; for node in nodes: pending = (node.encrypt(pending) if pending else b"") +
// node.finalize(); then the last pending bytes go to output. The tags of the nodes are kept for step 3.
func (pipeline *payloadEncryptionPipeline) finalize(output payloadCiphertextOutput) error {
	pendingBlock, outputBlock := pipeline.firstScratchBlock, pipeline.secondScratchBlock
	pendingLength := 0
	for nodeIndex := range pipeline.nodes {
		node := &pipeline.nodes[nodeIndex]
		outputLength := 0
		if pendingLength > 0 {
			var err error
			if outputLength, err = node.stream.Encrypt(pendingBlock[:pendingLength], outputBlock); err != nil {
				return err
			}
		}
		var finalBlock [primitives.AESBlockSize]byte
		finalLength, tag, err := node.stream.Finish(&finalBlock)
		if err != nil {
			return err
		}
		node.tag = tag
		totalLength := outputLength + finalLength
		if totalLength > len(outputBlock) { // Excluded by the bound in the file comment
			return common.NewError(common.ErrInternalError)
		}
		copy(outputBlock[outputLength:totalLength], finalBlock[:finalLength])
		clear(finalBlock[:])
		pendingLength = totalLength
		pendingBlock, outputBlock = outputBlock, pendingBlock
	}
	if pendingLength == 0 {
		return nil
	}
	return output.write(pendingBlock[:pendingLength])
}

// wipe clears the scratch blocks and the cipher streams.
func (pipeline *payloadEncryptionPipeline) wipe() {
	if pipeline == nil {
		return
	}
	clear(pipeline.firstScratchBlock)
	clear(pipeline.secondScratchBlock)
	for _, node := range pipeline.nodes {
		node.stream.Wipe()
	}
}
