// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

// Cryptainer files written from a reader, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of
// the encryptor specification, as the file helpers of the bindings and the encrypt-file command write them.

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
)

// encryptToFilesReadSize is the size of the reads of the source of EncryptToFiles.
const encryptToFilesReadSize = 64 * 1024

// EncryptedFiles are the files written by [EncryptToFiles].
type EncryptedFiles struct {
	// CryptainerFile is the path of the cryptainer file.
	CryptainerFile string
	// PayloadFile is the path of the payload file of an offloaded cryptainer, CryptainerFile followed by
	// OffloadedPayloadSuffix, or "" for an inline cryptainer.
	PayloadFile string
}

// NormalizeCryptainerBasename returns basename without a trailing ".crypt", ".crypt.json" or ".crypt.cbor" suffix,
// in any ASCII letter case: "Clip.CRYPT.JSON" gives "Clip". Only one suffix is removed: "Clip.crypt.crypt" gives
// "Clip.crypt".
func NormalizeCryptainerBasename(basename string) string {
	return hosttools.NormalizeCryptainerBasename(basename)
}

// CryptainerFileName returns the name of the cryptainer file of a basename in a document format: the normalized
// basename (NormalizeCryptainerBasename) followed by the lowercase cryptainer suffix of the format, so that "Clip"
// and "Clip.CRYPT" both give "Clip.crypt.cbor" in FormatCBOR.
func CryptainerFileName(basename string, format DocumentFormat) string {
	return NormalizeCryptainerBasename(basename) + format.CryptainerSuffix()
}

// isFileNameStem reports whether a normalized basename names a file of a directory: not empty, "." nor "..", and
// without a path separator, a volume name or a NUL character.
func isFileNameStem(stem string) bool {
	return stem != "" && stem != "." && stem != ".." && !strings.ContainsAny(stem, "/\x00") &&
		!strings.ContainsRune(stem, os.PathSeparator) && filepath.VolumeName(stem) == ""
}

// fileExistsError is the error of an output file that exists, matching fs.ErrExist.
func fileExistsError(path string) error {
	return common.WrapError(common.ErrSinkWriteFailure, &fs.PathError{Op: "open", Path: path, Err: fs.ErrExist})
}

// EncryptToFiles encrypts everything source gives, to its end, into a cryptainer file of directory named
// CryptainerFileName(basename, options.DocumentFormat) ("" for the current directory), and into its payload file,
// the same path followed by OffloadedPayloadSuffix, when offloaded (otherwise the payload ciphertext is inside the
// cryptainer, and kept in memory until it is written). The source is not closed.
//
// Existing files are never overwritten: they are refused before anything is encrypted, and both files are created
// exclusively, with an error matching [fs.ErrExist] (and ErrSinkWriteFailure). The encryptor is created before any
// file, the payload file is complete and flushed to its storage device before the cryptainer file is created, and
// the cryptainer file is flushed too, then their directory (on POSIX systems). On any failure, the files created are
// deleted and the error is returned:
//   - ErrInvalidArgument for a nil source, an invalid document format, or a basename that is not a file name once
//     normalized (empty, "." or "..", or holding a path separator), with the location "basename" for the latter;
//   - the errors of [NewInlineEncryptor] or [NewOffloadedEncryptor], of [Encryptor.Write], of
//     [Encryptor.FinalizeCryptainer] and of [FinishedCryptainer.WriteTo];
//   - ErrSinkWriteFailure wrapping the error of a file that cannot be created, written, flushed or closed, or of the
//     directory that cannot be flushed;
//   - an error of source, as is.
func EncryptToFiles(profile *DeviceProfile, metadata any, source io.Reader, directory, basename string,
	offloaded bool, options EncryptorOptions) (EncryptedFiles, error) {
	if source == nil || !options.DocumentFormat.Valid() {
		return EncryptedFiles{}, common.NewError(common.ErrInvalidArgument)
	}
	if !isFileNameStem(NormalizeCryptainerBasename(basename)) {
		return EncryptedFiles{}, common.NewErrorAt(common.ErrInvalidArgument, "basename")
	}
	files := EncryptedFiles{CryptainerFile: filepath.Join(directory, CryptainerFileName(basename,
		options.DocumentFormat))}
	paths := []string{files.CryptainerFile}
	if offloaded {
		files.PayloadFile = files.CryptainerFile + OffloadedPayloadSuffix
		paths = append(paths, files.PayloadFile)
	}
	// An early refusal only: the exclusive creation of the files is what guarantees that nothing is overwritten
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return EncryptedFiles{}, fileExistsError(path)
		}
	}

	var createdPaths []string
	var createdSinks []*hosttools.FileSink
	createFile := func(path string) (hosttools.OutputFile, error) {
		file, err := hosttools.OpenOutputFile(path, false)
		if err != nil {
			return nil, common.WrapError(common.ErrSinkWriteFailure, err)
		}
		createdPaths = append(createdPaths, path)
		sink := hosttools.NewFileSink(file)
		createdSinks = append(createdSinks, sink)
		return sink, nil
	}
	step, err := hosttools.EncryptToOutputFiles(hosttools.OutputFileEncryption[*Encryptor, *FinishedCryptainer]{
		Source:      source,
		ReadBuffer:  make([]byte, encryptToFilesReadSize),
		IsOffloaded: offloaded,
		NewEncryptor: func(payloadWriter io.Writer) (*Encryptor, error) {
			if payloadWriter == nil {
				return NewInlineEncryptor(profile, metadata, options)
			}
			return NewOffloadedEncryptor(profile, metadata, payloadWriter, options)
		},
		CreatePayloadFile:    func() (hosttools.OutputFile, error) { return createFile(files.PayloadFile) },
		CreateCryptainerFile: func() (hosttools.OutputFile, error) { return createFile(files.CryptainerFile) },
	})
	if step == hosttools.StepPayloadFileClosing {
		err = common.WrapError(common.ErrSinkWriteFailure, err)
	}
	if err == nil {
		if syncError := hosttools.SyncDirectoryOfFile(files.CryptainerFile); syncError != nil {
			err = common.WrapError(common.ErrSinkWriteFailure, syncError)
		}
	}
	if err != nil {
		for _, sink := range createdSinks {
			sink.Abandon() // Already closed on success
		}
		for index := len(createdPaths) - 1; index >= 0; index-- {
			_ = os.Remove(createdPaths[index]) // The error returned is the original one
		}
		return EncryptedFiles{}, err
	}
	return files, nil
}
