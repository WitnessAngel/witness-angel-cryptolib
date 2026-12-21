// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

// The encryption of a source into cryptainer files, shared by flightbox.EncryptToFiles and the encrypt-file command,
// which differ by how they create, commit and report their output files (encryptor specification, sections 7.3, 9
// and 11.1, rule 14): the encryptor is created first, so that a profile or metadata refused at creation leaves no
// file behind; the payload file is created next, written and flushed to its storage device, and the cryptainer file
// is created last.

import (
	"errors"
	"io"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

// typedCryptainerSuffixes are removed from a basename by NormalizeCryptainerBasename, the first that matches.
var typedCryptainerSuffixes = [...]string{".crypt.json", ".crypt.cbor", ".crypt", ".flightbox"}

// NormalizeCryptainerBasename returns basename without a trailing ".crypt", ".crypt.json", ".crypt.cbor" or
// ".flightbox" suffix in any ASCII case (only the first that matches is removed, as by the C tools), whatever the
// format of the cryptainer.
func NormalizeCryptainerBasename(basename string) string {
	for _, typedSuffix := range typedCryptainerSuffixes {
		if endsWithIgnoringASCIICase(basename, typedSuffix) {
			return basename[:len(basename)-len(typedSuffix)]
		}
	}
	return basename
}

// CryptainerEncryptor is what EncryptToOutputFiles needs of an encryptor, which flightbox.Encryptor provides.
type CryptainerEncryptor[F io.WriterTo] interface {
	io.Writer
	FinalizeCryptainer() (F, error)
	Close() error
}

// OutputFile is an output file being written. Close flushes what is buffered down to the storage device, and closes
// it.
type OutputFile interface {
	io.Writer
	Close() error
}

// EncryptionStep is the step of EncryptToOutputFiles that failed.
type EncryptionStep int

// The steps of EncryptToOutputFiles, in their order.
const (
	// NoFailedStep: the files are written.
	NoFailedStep EncryptionStep = iota
	// StepEncryptorCreation: NewEncryptor failed.
	StepEncryptorCreation
	// StepPayloadFileCreation: CreatePayloadFile failed.
	StepPayloadFileCreation
	// StepSourceReading: the source failed.
	StepSourceReading
	// StepPayloadEncryption: a Write of the encryptor failed.
	StepPayloadEncryption
	// StepFinalization: FinalizeCryptainer failed.
	StepFinalization
	// StepPayloadFileClosing: the payload file could not be flushed to its storage device and closed.
	StepPayloadFileClosing
	// StepCryptainerFileCreation: CreateCryptainerFile failed.
	StepCryptainerFileCreation
	// StepCryptainerFileWriting: the cryptainer could not be written, or its file flushed and closed.
	StepCryptainerFileWriting
	// StepFlightboxFileClosing: the flightbox file could not be closed (EncryptToFlightboxFile).
	StepFlightboxFileClosing
)

// OutputFileEncryption describes an encryption into output files, for EncryptToOutputFiles.
type OutputFileEncryption[E CryptainerEncryptor[F], F io.WriterTo] struct {
	// Source is read to its end, in reads filling ReadBuffer, which is cleared at the end.
	Source     io.Reader
	ReadBuffer []byte
	// IsOffloaded tells whether the payload ciphertext goes to a payload file.
	IsOffloaded bool
	// NewEncryptor creates the encryptor, offloaded to payloadWriter, or inline when payloadWriter is nil.
	NewEncryptor func(payloadWriter io.Writer) (E, error)
	// CreatePayloadFile creates the payload file, once the encryptor exists.
	CreatePayloadFile func() (OutputFile, error)
	// CreateCryptainerFile creates the cryptainer file, once the payload file is closed.
	CreateCryptainerFile func() (OutputFile, error)
}

// deferredPayloadWriter is the payload writer given to the encryptor before the payload file exists: the encryptor
// writes nothing to it at its creation.
type deferredPayloadWriter struct {
	file OutputFile
}

func (writer *deferredPayloadWriter) Write(p []byte) (int, error) {
	if writer.file == nil {
		return 0, errors.New("the payload file is not open")
	}
	return writer.file.Write(p)
}

// readChunk fills buffer from the source, short only at its end.
func readChunk(source io.Reader, buffer []byte) (int, error) {
	length, err := io.ReadFull(source, buffer)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return length, err
}

// EncryptToOutputFiles encrypts the source into the files created by the callbacks, and returns the step that
// failed, with its error (an error of the cryptainer writing being the sink-write-failure error when only the closing
// of the file failed), or NoFailedStep and nil. The encryptor is closed in any case. The output files left open by a
// failure, and the deletion of the files created, are the caller's.
func EncryptToOutputFiles[E CryptainerEncryptor[F], F io.WriterTo](encryption OutputFileEncryption[E, F]) (
	EncryptionStep, error) {
	if len(encryption.ReadBuffer) == 0 {
		return StepSourceReading, common.NewError(common.ErrInvalidArgument)
	}
	var payloadWriter *deferredPayloadWriter
	var encryptorPayloadWriter io.Writer
	if encryption.IsOffloaded {
		payloadWriter = &deferredPayloadWriter{}
		encryptorPayloadWriter = payloadWriter
	}
	encryptor, err := encryption.NewEncryptor(encryptorPayloadWriter)
	if err != nil {
		return StepEncryptorCreation, err
	}
	defer encryptor.Close()
	defer clear(encryption.ReadBuffer)

	if encryption.IsOffloaded {
		file, err := encryption.CreatePayloadFile()
		if err != nil {
			return StepPayloadFileCreation, err
		}
		payloadWriter.file = file
	}
	for {
		readCount, err := readChunk(encryption.Source, encryption.ReadBuffer)
		if err != nil {
			return StepSourceReading, err
		}
		if readCount > 0 {
			if _, err := encryptor.Write(encryption.ReadBuffer[:readCount]); err != nil {
				return StepPayloadEncryption, err
			}
		}
		if readCount < len(encryption.ReadBuffer) {
			break
		}
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		return StepFinalization, err
	}
	if encryption.IsOffloaded {
		file := payloadWriter.file
		payloadWriter.file = nil
		if err := file.Close(); err != nil {
			return StepPayloadFileClosing, err
		}
	}

	cryptainerFile, err := encryption.CreateCryptainerFile()
	if err != nil {
		return StepCryptainerFileCreation, err
	}
	_, err = finished.WriteTo(cryptainerFile)
	if closeError := cryptainerFile.Close(); closeError != nil && err == nil {
		err = common.WrapError(common.ErrSinkWriteFailure, closeError)
	}
	if err != nil {
		return StepCryptainerFileWriting, err
	}
	return NoFailedStep, nil
}
