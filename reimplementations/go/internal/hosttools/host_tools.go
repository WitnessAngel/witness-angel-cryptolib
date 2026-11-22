// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Package hosttools is what the two commands share, with the behaviour of the C tools of
// reimplementations/c-language/tools (wa_tool_common.c), so that the same interoperability tests drive them: file
// reading and output files, cryptainer file naming (encryptor specification, section 9), document format names,
// hex and decimal arguments.
package hosttools

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/internal/encoding"
)

// DocumentFormatNames are the names of the document formats of the build, "json" first; a Go build always has
// both.
var DocumentFormatNames = []string{"json", "cbor"}

// ReadFile returns the whole content of a file, or of the standard input for "-".
func ReadFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

// FileExists reports whether something exists at path, symbolic links being followed.
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// FilesAreSame reports whether both paths lead to the same existing file, under any name (relative paths, links).
func FilesAreSame(pathA, pathB string) bool {
	statusA, errA := os.Stat(pathA)
	statusB, errB := os.Stat(pathB)
	return errA == nil && errB == nil && os.SameFile(statusA, statusB)
}

// OpenOutputFile creates an output file: only if nothing exists at path, unless force is set (the file is then
// truncated).
func OpenOutputFile(path string, force bool) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	return os.OpenFile(path, flags, 0o644)
}

// OpenTemporaryOutputFile creates a new file next to finalPath, named finalPath.tmp-NNN, to be renamed over it once
// complete; it returns the file and its path, or false.
func OpenTemporaryOutputFile(finalPath string) (*os.File, string, bool) {
	for attempt := 0; attempt < 1000; attempt++ {
		temporaryPath := fmt.Sprintf("%s.tmp-%03d", finalPath, attempt)
		file, err := OpenOutputFile(temporaryPath, false)
		if err == nil {
			return file, temporaryPath, true
		}
		if !FileExists(temporaryPath) {
			break // Not a name clash: the directory is not writable
		}
	}
	return nil, "", false
}

// ReplaceFile moves a complete file to its final path, replacing what is there.
func ReplaceFile(sourcePath, destinationPath string) error {
	return os.Rename(sourcePath, destinationPath)
}

// FileSink is a buffered output file.
type FileSink struct {
	file   *os.File
	writer *bufio.Writer
}

// NewFileSink returns a sink writing to file.
func NewFileSink(file *os.File) *FileSink {
	return &FileSink{file: file, writer: bufio.NewWriterSize(file, 64*1024)}
}

// Write writes p, buffered.
func (sink *FileSink) Write(p []byte) (int, error) {
	return sink.writer.Write(p)
}

// Close writes what is still buffered and closes the file, returning the first error.
func (sink *FileSink) Close() error {
	flushError := sink.writer.Flush()
	closeError := sink.file.Close()
	if flushError != nil {
		return flushError
	}
	return closeError
}

// Abandon closes the file without writing what is buffered.
func (sink *FileSink) Abandon() {
	_ = sink.file.Close()
}

// equalsIgnoringASCIICase compares as the C tools do: only ASCII letters are case-folded.
func equalsIgnoringASCIICase(text, other string) bool {
	if len(text) != len(other) {
		return false
	}
	for index := 0; index < len(text); index++ {
		a, b := text[index], other[index]
		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func endsWithIgnoringASCIICase(text, suffix string) bool {
	return len(text) >= len(suffix) && equalsIgnoringASCIICase(text[len(text)-len(suffix):], suffix)
}

// BuildCryptainerPath returns the path of the cryptainer file of an output basename (encryptor specification,
// section 9): a trailing ".crypt", ".crypt.json" or ".crypt.cbor", in any case, is replaced by the lowercase suffix
// of the format; false when nothing is left to name the file.
func BuildCryptainerPath(basename string, format common.DocumentFormat) (string, bool) {
	stem := basename
	for _, typedSuffix := range []string{".crypt.json", ".crypt.cbor", ".crypt"} {
		if endsWithIgnoringASCIICase(stem, typedSuffix) {
			stem = stem[:len(stem)-len(typedSuffix)]
			break
		}
	}
	if stem == "" || stem[len(stem)-1] == '/' || stem[len(stem)-1] == '\\' {
		return "", false
	}
	return stem + format.CryptainerSuffix(), true
}

// BuildPayloadPath returns the path of the offloaded payload file of a cryptainer file.
func BuildPayloadPath(cryptainerPath string) string {
	return cryptainerPath + encoding.OffloadedPayloadSuffix
}

// ParseDocumentFormat parses "json" or "cbor", in any ASCII case.
func ParseDocumentFormat(name string) (common.DocumentFormat, bool) {
	switch {
	case equalsIgnoringASCIICase(name, "json"):
		return common.FormatExtendedJSON, true
	case equalsIgnoringASCIICase(name, "cbor"):
		return common.FormatCBOR, true
	}
	return 0, false
}

// DecodeHex returns the bytes of hexadecimal digits of any case, or false for anything else.
func DecodeHex(digits string) ([]byte, bool) {
	decoded, err := hex.DecodeString(digits)
	return decoded, err == nil
}

// EncodeHex returns lowercase hexadecimal digits.
func EncodeHex(bytes []byte) string {
	return hex.EncodeToString(bytes)
}

// ParseUnsigned parses decimal digits only (no sign, space nor prefix) into a 64-bit value, or returns false.
func ParseUnsigned(text string) (uint64, bool) {
	if text == "" {
		return 0, false
	}
	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	return value, err == nil
}

// CommandLineArguments returns the arguments after the program name, or false if one of them is not valid UTF-8.
func CommandLineArguments() ([]string, bool) {
	arguments := os.Args[1:]
	for _, argument := range arguments {
		if !utf8.ValidString(argument) {
			return nil, false
		}
	}
	return arguments, true
}
