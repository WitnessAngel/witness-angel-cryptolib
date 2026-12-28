// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Package hosttools is what the two commands share, with the behaviour of the C tools of
// ports/reimplementations/c-language/tools (wa_tool_common.c), so that the same interoperability tests drive them: file
// reading and output files, cryptainer file naming (encryptor specification, section 9) and Unicode normalization of
// names, the encryption into output files, document format names, hex and decimal arguments. flightbox.EncryptToFiles
// uses its file naming, output files and encryption into output files too.
package hosttools

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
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

// defaultOutputPermissions are the permission bits of a created output file (POSIX systems; the umask narrows them).
const defaultOutputPermissions os.FileMode = 0o644

// OpenOutputFile creates an output file: only if nothing exists at path, unless force is set (the file is then
// truncated).
func OpenOutputFile(path string, force bool) (*os.File, error) {
	return openOutputFileWithPermissions(path, force, defaultOutputPermissions)
}

func openOutputFileWithPermissions(path string, force bool, permissions os.FileMode) (*os.File, error) {
	flags := os.O_WRONLY | os.O_CREATE
	if force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	return os.OpenFile(path, flags, permissions)
}

// openNewSiblingFile creates exclusively a new file next to path, named path.KIND-NNN (kind being 3 letters) with the
// first number whose creation does not fail because the name exists, whatever it names (a symbolic link to nothing
// or a directory included, which is left as it is), and returns it with its path, or false; any other error of the
// creation stops the search (a directory which is not writable). On Windows, a creation over a directory fails with
// "is a directory", not with "file exists": siblingNameIsTaken tells it apart from an unwritable directory.
func openNewSiblingFile(path, kind string, permissions os.FileMode) (*os.File, string, bool) {
	for attempt := 0; attempt < 1000; attempt++ {
		siblingPath := fmt.Sprintf("%s.%s-%03d", path, kind, attempt)
		file, err := openOutputFileWithPermissions(siblingPath, false, permissions)
		if err == nil {
			return file, siblingPath, true
		}
		if !siblingNameIsTaken(siblingPath, err) {
			break // Not a name clash: the directory is not writable
		}
	}
	return nil, "", false
}

// OpenTemporaryOutputFile creates a new file next to finalPath, named finalPath.tmp-NNN, to be renamed to it once
// complete; it returns the file and its path, or false. On POSIX systems, it has the permissions 0644 narrowed by the
// umask, except that with isForced, the file which replaces an existing regular file keeps its permission bits (not
// its owner), as with the C tools: a private file must not become readable by others. It is created with them at
// most, the umask narrowing them, then given exactly them. Without isForced, nothing is replaced: a file appearing at
// finalPath is refused by the renaming.
func OpenTemporaryOutputFile(finalPath string, isForced bool) (*os.File, string, bool) {
	permissions, isReplacing := defaultOutputPermissions, false
	if isForced {
		permissions, isReplacing = permissionsOfReplacedFile(finalPath)
	}
	file, temporaryPath, ok := openNewSiblingFile(finalPath, "tmp", permissions)
	if ok && isReplacing {
		if err := file.Chmod(permissions); err != nil {
			_ = file.Close()
			_ = os.Remove(temporaryPath)
			return nil, "", false
		}
	}
	return file, temporaryPath, ok
}

// ReplaceFile moves a complete file to its final path, replacing what is there. On Windows the renaming is written
// through to the storage device before it returns, a directory being impossible to synchronize there.
func ReplaceFile(sourcePath, destinationPath string) error {
	return replaceFile(sourcePath, destinationPath)
}

// MoveFileAside renames the file at path to a new name next to it, path.old-NNN, which it returns, or false. The
// name is reserved by an empty file, which the renaming replaces.
func MoveFileAside(path string) (string, bool) {
	reservingFile, backupPath, ok := openNewSiblingFile(path, "old", defaultOutputPermissions)
	if !ok {
		return "", false
	}
	_ = reservingFile.Close()
	if ReplaceFile(path, backupPath) != nil {
		_ = os.Remove(backupPath)
		return "", false
	}
	return backupPath, true
}

// RemoveFile deletes a file.
func RemoveFile(path string) error {
	return os.Remove(path)
}

// FileIsReadOnly reports whether path is a file that cannot be replaced for its read-only attribute: only on
// Windows, replacing or deleting a file needing only a writable directory on POSIX systems. A symbolic link is not
// followed: its own attributes are read, so a link to a read-only file is replaced or removed, not refused.
func FileIsReadOnly(path string) bool {
	return fileIsReadOnly(path)
}

// SyncDirectoryOfFile flushes to its storage device the directory holding path, so that the files created, renamed
// and deleted there survive a power loss: on POSIX systems, a directory which cannot be opened for lack of permission
// (EACCES, EPERM, such as a 0300 drop box), or whose file system cannot synchronize directories (EINVAL), having
// nothing to synchronize. On Windows it does nothing, renamings being written through.
func SyncDirectoryOfFile(path string) error {
	return syncDirectoryOfFile(path)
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

// Close writes what is still buffered, flushes the file down to its storage device, and closes it, returning the
// first error: a file is only renamed, or reported as written, when it would survive a power loss.
func (sink *FileSink) Close() error {
	flushError := sink.writer.Flush()
	syncError := sink.file.Sync()
	closeError := sink.file.Close()
	if flushError != nil {
		return flushError
	}
	if syncError != nil {
		return syncError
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
// section 9): a trailing ".crypt", ".crypt.json", ".crypt.cbor" or ".flightbox", in any case, is replaced by the
// lowercase suffix of the format (NormalizeCryptainerBasename); false when nothing is left to name the file, or on
// Windows when its file name holds a colon (isOutputStem).
func BuildCryptainerPath(basename string, format common.DocumentFormat) (string, bool) {
	stem := NormalizeCryptainerBasename(basename)
	if !isOutputStem(stem) {
		return "", false
	}
	return stem + format.CryptainerSuffix(), true
}

// isOutputStem reports whether a normalized output basename names a file (section 3.3 of the command-line
// specification): something is left after its last '/' or '\\', and on Windows this file name holds no colon, which
// would name an NTFS alternate data stream ("name:stream") or a path relative to the current directory of a drive
// ("C:clip"); a colon in the directory part is left to the system.
func isOutputStem(stem string) bool {
	if stem == "" || stem[len(stem)-1] == '/' || stem[len(stem)-1] == '\\' {
		return false
	}
	return runtime.GOOS != "windows" || !strings.ContainsRune(stem[strings.LastIndexAny(stem, `/\`)+1:], ':')
}

// NFCName returns the Unicode Normalization Form C of a name (CLI specification section 2.5): e.g. "e" followed by
// U+0301 becomes U+00E9, so that a name has the same bytes whatever the system which typed it. NFC, not NFKC:
// compatibility characters such as U+FB01 are kept. A name that is not valid UTF-8 is returned as given, never
// partially normalized (the commands refuse such arguments anyway).
func NFCName(name string) string {
	if !utf8.ValidString(name) {
		return name
	}
	return norm.NFC.String(name)
}

// PathWithNFCName returns path with its last component (after the last '/', or '/' or '\\' on Windows) converted by
// NFCName: the directory part designates existing directories, so it is kept as given.
func PathWithNFCName(path string) string {
	nameStart := strings.LastIndexByte(path, '/') + 1
	if runtime.GOOS == "windows" {
		nameStart = max(nameStart, strings.LastIndexByte(path, '\\')+1)
	}
	return path[:nameStart] + NFCName(path[nameStart:])
}

// BuildFlightboxFilePath returns the path of the flightbox file of an output basename (section 3.3 of the
// command-line specification): the normalized basename followed by ".flightbox"; false when nothing is left to name
// the file, or on Windows when its file name holds a colon (isOutputStem).
func BuildFlightboxFilePath(basename string) (string, bool) {
	stem := NormalizeCryptainerBasename(basename)
	if !isOutputStem(stem) {
		return "", false
	}
	return stem + FlightboxFileSuffix, true
}

// FlightboxFileSuffix and TemporaryFileSuffix name a flightbox file and its temporary file.
const (
	FlightboxFileSuffix = ".flightbox"
	TemporaryFileSuffix = "~"
)

// CreateFlightboxTemporaryFile creates exclusively the temporary file of a flightbox file. On POSIX systems, the
// file which will replace an existing regular file at finalPath gets its permission bits (not its owner), as
// OpenTemporaryOutputFile does; a symbolic link is not followed. Otherwise it gets the default permissions.
func CreateFlightboxTemporaryFile(temporaryPath, finalPath string) (*os.File, error) {
	permissions, isReplacing := permissionsOfReplacedFile(finalPath)
	file, err := openOutputFileWithPermissions(temporaryPath, false, permissions)
	if err != nil {
		return nil, err
	}
	if isReplacing {
		if err := file.Chmod(permissions); err != nil {
			_ = file.Close()
			_ = os.Remove(temporaryPath)
			return nil, err
		}
	}
	return file, nil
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
// On Windows, Go gives the unpaired surrogates of the UTF-16 command line in WTF-8, which is not valid UTF-8: they
// are refused too, as the C and Rust tools refuse them.
func CommandLineArguments() ([]string, bool) {
	arguments := os.Args[1:]
	for _, argument := range arguments {
		if !utf8.ValidString(argument) {
			return nil, false
		}
	}
	return arguments, true
}
