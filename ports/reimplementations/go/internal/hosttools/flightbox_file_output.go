// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

// The encryption of a source into a flightbox file, shared by flightbox.EncryptToFiles and the encrypt-file command
// (section 11.3 of the flightbox file format specification, section 3.4 of the command-line specification): the
// library writes the file as it encrypts, to a destination that creates the temporary file at its first write only,
// so that a creation failing its checks creates no file. The renaming of the temporary file, and its deletion on
// failure, are the caller's.

import (
	"bufio"
	"errors"
	"io"
	"os"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// flightboxFileBufferSize is the size of the buffer of a FlightboxFileOutput.
const flightboxFileBufferSize = 64 * 1024

// errFlightboxFileClosed is the error of a write to a closed FlightboxFileOutput.
var errFlightboxFileClosed = errors.New("the flightbox file is closed")

// FlightboxFileOutput is the destination of a flightbox file encryptor writing the file at a path. The file is
// created by the create function given, at the first write. Writes are buffered: Flush hands them to the operating
// system, which EncryptToFlightboxFile does after each chunk call, and Sync, which the library calls after the head
// and after the tail, flushes them, then commits the file to its storage device.
type FlightboxFileOutput struct {
	path      string
	create    func(path string) (*os.File, error)
	file      *os.File
	writer    *bufio.Writer
	isCreated bool
	isClosed  bool
}

// NewFlightboxFileOutput returns the output of a file at path, which create makes at the first write.
func NewFlightboxFileOutput(path string, create func(path string) (*os.File, error)) *FlightboxFileOutput {
	return &FlightboxFileOutput{path: path, create: create}
}

// Path returns the path of the file.
func (output *FlightboxFileOutput) Path() string {
	return output.path
}

// IsCreated reports whether the file was created, by a first write.
func (output *FlightboxFileOutput) IsCreated() bool {
	return output.isCreated
}

// Write creates the file at the first call, then writes p, buffered.
func (output *FlightboxFileOutput) Write(p []byte) (int, error) {
	if output.isClosed {
		return 0, errFlightboxFileClosed
	}
	if output.file == nil {
		file, err := output.create(output.path)
		if err != nil {
			return 0, err
		}
		output.file, output.isCreated = file, true
		output.writer = bufio.NewWriterSize(file, flightboxFileBufferSize)
	}
	return output.writer.Write(p)
}

// Flush hands what is buffered to the operating system.
func (output *FlightboxFileOutput) Flush() error {
	if output.writer == nil || output.isClosed {
		return nil
	}
	return output.writer.Flush()
}

// Sync flushes what is buffered, then commits the file to its storage device.
func (output *FlightboxFileOutput) Sync() error {
	if output.isClosed {
		return errFlightboxFileClosed
	}
	if output.file == nil {
		return nil // Nothing written
	}
	if err := output.writer.Flush(); err != nil {
		return err
	}
	return output.file.Sync()
}

// Close flushes what is buffered, and closes the file, returning the first error.
func (output *FlightboxFileOutput) Close() error {
	if output.isClosed || output.file == nil {
		output.isClosed = true
		return nil
	}
	output.isClosed = true
	flushError := output.writer.Flush()
	closeError := output.file.Close()
	if flushError != nil {
		return flushError
	}
	return closeError
}

// Abandon closes the file without writing what is buffered.
func (output *FlightboxFileOutput) Abandon() {
	if !output.isClosed && output.file != nil {
		_ = output.file.Close()
	}
	output.isClosed = true
}

// EncryptToFlightboxFile encrypts the source into a flightbox file: newEncryptor creates the encryptor over output,
// which writes the label and the head; the source is read to its end in reads filling readBuffer (cleared at the
// end), each one given to the encryptor, then flushed to the operating system; the encryptor is finalized, and the
// file closed. It returns the step that failed, with its error, or NoFailedStep and nil; a failure to flush the
// output after a chunk is returned at StepPayloadEncryption, as the sink-write-failure error, and a failure to close
// it at StepFlightboxFileClosing, as is. The encryptor is closed in any case. The output left open by a failure, the
// renaming of the file and its deletion are the caller's.
func EncryptToFlightboxFile[E CryptainerEncryptor[F], F io.WriterTo](source io.Reader, readBuffer []byte,
	newEncryptor func(destination *FlightboxFileOutput) (E, error), output *FlightboxFileOutput) (EncryptionStep,
	error) {
	if len(readBuffer) == 0 {
		return StepSourceReading, common.NewError(common.ErrInvalidArgument)
	}
	encryptor, err := newEncryptor(output)
	if err != nil {
		return StepEncryptorCreation, err
	}
	defer encryptor.Close()
	defer clear(readBuffer)
	for {
		readCount, err := readChunk(source, readBuffer)
		if err != nil {
			return StepSourceReading, err
		}
		if readCount > 0 {
			if _, err := encryptor.Write(readBuffer[:readCount]); err != nil {
				return StepPayloadEncryption, err
			}
			// Section 5.1, step 2: each chunk is handed to the operating system once written
			if err := output.Flush(); err != nil {
				return StepPayloadEncryption, common.WrapError(common.ErrSinkWriteFailure, err)
			}
		}
		if readCount < len(readBuffer) {
			break
		}
	}
	if _, err := encryptor.FinalizeCryptainer(); err != nil {
		return StepFinalization, err
	}
	if err := output.Close(); err != nil {
		return StepFlightboxFileClosing, err
	}
	return NoFailedStep, nil
}
