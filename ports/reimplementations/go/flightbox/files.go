// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox

// Cryptainer files written from a reader, with the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of
// the encryptor specification, and of sections 5.1 and 11.3 of the flightbox file format specification, as the file
// helpers of the bindings and the encrypt-file command write them.

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
)

// encryptToFilesReadSize is the size of the reads of the source of EncryptToFiles.
const encryptToFilesReadSize = 64 * 1024

// CryptainerLayout is where [EncryptToFiles] puts the payload ciphertext.
type CryptainerLayout int

const (
	// InlineLayout puts the payload ciphertext inside the cryptainer file, which keeps it in memory until it is
	// written.
	InlineLayout CryptainerLayout = iota
	// OffloadedLayout puts the payload ciphertext in a payload file, next to the cryptainer file.
	OffloadedLayout
	// FlightboxFileLayout writes a single flightbox file, the cryptainer and its payload ciphertext together, as they
	// are encrypted (flightbox file format specification).
	FlightboxFileLayout
)

// Valid reports whether layout is one of the layouts above.
func (layout CryptainerLayout) Valid() bool {
	return layout == InlineLayout || layout == OffloadedLayout || layout == FlightboxFileLayout
}

// EncryptedFiles are the files written by [EncryptToFiles].
type EncryptedFiles struct {
	// CryptainerFile is the path of the cryptainer file, or of the flightbox file.
	CryptainerFile string
	// PayloadFile is the path of the payload file of an offloaded cryptainer, CryptainerFile followed by
	// OffloadedPayloadSuffix, or "" for the inline and flightbox file layouts.
	PayloadFile string
}

// NormalizeCryptainerBasename returns basename in Unicode NFC (CLI specification section 2.5, rule 14 of section 11.1
// of the encryptor specification), without a trailing ".crypt", ".crypt.json", ".crypt.cbor" or ".flightbox" suffix,
// in any ASCII letter case: "Clip.CRYPT.JSON" gives "Clip", and "Cafe" followed by U+0301 gives "Caf" followed by
// U+00E9. Only one suffix is removed: "Clip.crypt.crypt" gives "Clip.crypt". NFC, not NFKC: compatibility characters
// such as U+FB01 are kept. A basename that is not valid UTF-8 is used as given.
func NormalizeCryptainerBasename(basename string) string {
	return hosttools.NormalizeCryptainerBasename(hosttools.NFCName(basename))
}

// CryptainerFileName returns the name of the cryptainer file of a basename in a document format: the normalized
// basename (NormalizeCryptainerBasename) followed by the lowercase cryptainer suffix of the format, so that "Clip"
// and "Clip.CRYPT" both give "Clip.crypt.cbor" in FormatCBOR.
func CryptainerFileName(basename string, format DocumentFormat) string {
	return NormalizeCryptainerBasename(basename) + format.CryptainerSuffix()
}

// FlightboxFileName returns the name of the flightbox file of a basename: the normalized basename
// (NormalizeCryptainerBasename) followed by FlightboxFileSuffix, so that "Clip", "Clip.crypt" and "Clip.FLIGHTBOX" all
// give "Clip.flightbox".
func FlightboxFileName(basename string) string {
	return NormalizeCryptainerBasename(basename) + FlightboxFileSuffix
}

// isFileNameStem reports whether a normalized basename names a file of a directory: not empty, "." nor "..", and
// without a path separator, a volume name or a NUL character, nor a colon on Windows, where "name:stream" would name
// an NTFS alternate data stream of the file "name".
func isFileNameStem(stem string) bool {
	return stem != "" && stem != "." && stem != ".." && !strings.ContainsAny(stem, "/\x00") &&
		!strings.ContainsRune(stem, os.PathSeparator) && filepath.VolumeName(stem) == "" &&
		!(runtime.GOOS == "windows" && strings.ContainsRune(stem, ':'))
}

// fileExistsError is the error of an output file that exists, matching fs.ErrExist.
func fileExistsError(path string) error {
	return common.WrapError(common.ErrSinkWriteFailure, &fs.PathError{Op: "open", Path: path, Err: fs.ErrExist})
}

// EncryptToFiles encrypts everything source gives, to its end, into files of directory ("" for the current
// directory), with the layout given (the source is not closed):
//   - InlineLayout: a cryptainer file named CryptainerFileName(basename, options.DocumentFormat), holding the payload
//     ciphertext, which is kept in memory until it is written;
//   - OffloadedLayout: the same cryptainer file, and its payload file, the same path followed by
//     OffloadedPayloadSuffix;
//   - FlightboxFileLayout: a flightbox file named FlightboxFileName(basename), written as the payload is encrypted
//     (see [NewFlightboxFileEncryptor]); options.DocumentFormat must be FormatCBOR, or FormatExtendedJSON as the zero
//     value, the flightbox file being WA-CBOR in both cases.
//
// Existing files are never overwritten: they are refused before anything is encrypted, with an error matching
// [fs.ErrExist] (and ErrSinkWriteFailure).
//
// For the inline and offloaded layouts, both files are created exclusively. The encryptor is created before any file,
// the payload file is complete and flushed to its storage device before the cryptainer file is created, and the
// cryptainer file is flushed too, then their directory (on POSIX systems; a directory that cannot be opened for lack
// of permission, such as a write-only drop-box directory, has nothing to flush).
//
// For the flightbox file layout, the file is written under its name followed by TemporaryFileSuffix ("~"), created
// exclusively at the first write of the encryptor, so that a creation failing its checks creates no file; an existing
// "~" file is refused too. The file is flushed to its storage device after the head and after the tail, and each
// chunk is handed to the operating system as it is written. It is then renamed to its final name without replacing a
// file of that name, which another process may have created meanwhile: renameat2() with RENAME_NOREPLACE on Linux,
// renamex_np() with RENAME_EXCL on Apple systems, MoveFileExW() without MOVEFILE_REPLACE_EXISTING on Windows, and
// link() then unlink() elsewhere or on the file systems without these; on a file system without hard links either,
// the absence of the final file is checked before a plain rename, leaving a race with a file created in between. The
// directory is then flushed (on POSIX systems, as for the other layouts).
//
// On any failure, the files created ("~" included) are deleted and the error is returned:
//   - ErrInvalidArgument for a nil source, an invalid layout, an invalid document format, or a basename that is not
//     a file name once normalized (empty, "." or "..", or holding a path separator, or a colon on Windows, which
//     would name an NTFS alternate data stream), with the location "basename" for the latter;
//   - the errors of [NewInlineEncryptor], [NewOffloadedEncryptor] or [NewFlightboxFileEncryptor], of
//     [Encryptor.Write], of [Encryptor.FinalizeCryptainer] and of [FinishedCryptainer.WriteTo];
//   - ErrSinkWriteFailure wrapping the error of a file that cannot be created, written, flushed, closed or renamed
//     (matching [fs.ErrExist] when the final file appeared during the encryption), or of the directory that cannot be
//     flushed;
//   - an error of source, as is.
func EncryptToFiles(profile *DeviceProfile, metadata any, source io.Reader, directory, basename string,
	layout CryptainerLayout, options EncryptorOptions) (EncryptedFiles, error) {
	if source == nil || !layout.Valid() || !options.DocumentFormat.Valid() {
		return EncryptedFiles{}, common.NewError(common.ErrInvalidArgument)
	}
	if !isFileNameStem(NormalizeCryptainerBasename(basename)) {
		return EncryptedFiles{}, common.NewErrorAt(common.ErrInvalidArgument, "basename")
	}
	if layout == FlightboxFileLayout {
		return encryptToFlightboxFile(profile, metadata, source, filepath.Join(directory, FlightboxFileName(basename)),
			options)
	}
	offloaded := layout == OffloadedLayout
	files := EncryptedFiles{CryptainerFile: filepath.Join(directory, CryptainerFileName(basename,
		options.DocumentFormat))}
	paths := []string{files.CryptainerFile}
	if offloaded {
		files.PayloadFile = files.CryptainerFile + OffloadedPayloadSuffix
		paths = append(paths, files.PayloadFile)
	}
	if err := refuseExistingFiles(paths); err != nil {
		return EncryptedFiles{}, err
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

// refuseExistingFiles returns the error of the first of paths that exists (a symbolic link included): an early
// refusal only, the exclusive creation of the files being what guarantees that nothing is overwritten.
func refuseExistingFiles(paths []string) error {
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return fileExistsError(path)
		}
	}
	return nil
}

// encryptToFlightboxFile is EncryptToFiles with the flightbox file layout, writing the file at path.
func encryptToFlightboxFile(profile *DeviceProfile, metadata any, source io.Reader, path string,
	options EncryptorOptions) (EncryptedFiles, error) {
	temporaryPath := path + TemporaryFileSuffix
	if err := refuseExistingFiles([]string{path, temporaryPath}); err != nil {
		return EncryptedFiles{}, err
	}
	// The encryptor wraps the errors of its destination, file creation included, in ErrSinkWriteFailure
	output := hosttools.NewFlightboxFileOutput(temporaryPath, func(temporaryPath string) (*os.File, error) {
		return hosttools.OpenOutputFile(temporaryPath, false)
	})
	isRenamed := false
	step, err := hosttools.EncryptToFlightboxFile(source, make([]byte, encryptToFilesReadSize),
		func(destination *hosttools.FlightboxFileOutput) (*Encryptor, error) {
			return NewFlightboxFileEncryptor(profile, metadata, destination, options)
		}, output)
	if step == hosttools.StepFlightboxFileClosing {
		err = common.WrapError(common.ErrSinkWriteFailure, err)
	}
	if err == nil {
		if renameError := hosttools.RenameWithoutReplacement(temporaryPath, path); renameError != nil {
			err = common.WrapError(common.ErrSinkWriteFailure, renameError)
		} else {
			isRenamed = true
		}
	}
	if err == nil {
		if syncError := hosttools.SyncDirectoryOfFile(path); syncError != nil {
			err = common.WrapError(common.ErrSinkWriteFailure, syncError)
		}
	}
	if err != nil {
		output.Abandon() // Already closed once finalized
		if isRenamed {
			_ = os.Remove(path) // The error returned is the original one
		} else if output.IsCreated() {
			_ = os.Remove(temporaryPath)
		}
		return EncryptedFiles{}, err
	}
	return EncryptedFiles{CryptainerFile: path}, nil
}
