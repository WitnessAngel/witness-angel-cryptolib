// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

func TestCryptainerPathsFollowTheNamingOfTheSpecification(t *testing.T) {
	for _, format := range []common.DocumentFormat{common.FormatExtendedJSON, common.FormatCBOR} {
		suffix := format.CryptainerSuffix()
		for _, names := range [][2]string{
			{"clip.mp4", "clip.mp4"},
			{"Clip.CRYPT", "Clip"},
			{"dir/clip.crypt.json", "dir/clip"},
			{"clip.Crypt.CBOR", "clip"},
			{"clip.crypt.crypt", "clip.crypt"},
			{"clip.json", "clip.json"},
			{"clip.FLIGHTBOX", "clip"}, // Whatever the format (GO-PAR-3)
		} {
			if path, ok := BuildCryptainerPath(names[0], format); !ok || path != names[1]+suffix {
				t.Errorf("%s: %q", names[0], path)
			}
		}
		for _, basename := range []string{"", ".crypt", "dir/", "dir\\", "dir/.crypt.cbor"} {
			if path, ok := BuildCryptainerPath(basename, format); ok {
				t.Errorf("%q: %q", basename, path)
			}
		}
	}
	if BuildPayloadPath("clip.crypt.cbor") != "clip.crypt.cbor.payload" {
		t.Fatal("payload path")
	}
}

// "Caf\u00e9" with U+00E9 (NFC), and with "e" followed by U+0301 (NFD)
const (
	nfcCafe = "Caf\u00e9"
	nfdCafe = "Cafe\u0301"
)

func TestNamesAreConvertedToNFC(t *testing.T) {
	for _, names := range [][2]string{
		{nfdCafe, nfcCafe},
		{nfcCafe, nfcCafe},
		{"recording.bin", "recording.bin"},
		{"", ""},
		{"\u1112\u1161\u11ab", "\ud55c"}, // Hangul conjoining jamo
		{"Tie\u0302\u0301ng Vie\u0323\u0302t", "Ti\u1ebfng Vi\u1ec7t"}, // Stacked marks of Vietnamese
		{"\ufb01le\u00b2", "\ufb01le\u00b2"},                           // NFC, not NFKC
		// Not valid UTF-8: kept as given, never partially normalized
		{"Caf\xe9", "Caf\xe9"},
		{nfdCafe + "\xe9", nfdCafe + "\xe9"},
		{nfdCafe + "\xed\xb2\x80", nfdCafe + "\xed\xb2\x80"}, // Encoded surrogate
	} {
		if name := NFCName(names[0]); name != names[1] {
			t.Errorf("%q: %q", names[0], name)
		}
	}
}

func TestOnlyTheLastPathComponentIsConvertedToNFC(t *testing.T) {
	nfdDirectory := "Re\u0301p"
	backslashedPath := nfdDirectory + "\\" + nfdCafe
	expectedBackslashedPath := "R\u00e9p\\" + nfcCafe // A backslash is part of a name outside Windows
	if runtime.GOOS == "windows" {
		expectedBackslashedPath = nfdDirectory + "\\" + nfcCafe
	}
	for _, paths := range [][2]string{
		{nfdCafe, nfcCafe},
		{nfdDirectory + "/" + nfdCafe, nfdDirectory + "/" + nfcCafe},
		{"/abs/" + nfdDirectory + "/x", "/abs/" + nfdDirectory + "/x"},
		{nfdDirectory + "/", nfdDirectory + "/"},
		{backslashedPath, expectedBackslashedPath},
	} {
		if path := PathWithNFCName(paths[0]); path != paths[1] {
			t.Errorf("%q: %q", paths[0], path)
		}
	}
	// Normalized first, then the cryptainer suffix is stripped in any letter case
	if path, ok := BuildCryptainerPath(PathWithNFCName(nfdCafe+".CRYPT"), common.FormatCBOR); !ok ||
		path != nfcCafe+".crypt.cbor" {
		t.Errorf("%q", path)
	}
}

func TestFormatsHexAndNumbersAreParsedAsTheCToolsDo(t *testing.T) {
	if format, ok := ParseDocumentFormat("JSON"); !ok || format != common.FormatExtendedJSON {
		t.Fatal("JSON")
	}
	if format, ok := ParseDocumentFormat("cbor"); !ok || format != common.FormatCBOR {
		t.Fatal("cbor")
	}
	// Only ASCII letters are case-folded: U+017F (long s) folds to "s" in Unicode
	for _, name := range []string{"yaml", "json ", "jſon", ""} {
		if _, ok := ParseDocumentFormat(name); ok {
			t.Errorf("%q", name)
		}
	}
	if decoded, ok := DecodeHex("00fFa5"); !ok || !bytes.Equal(decoded, []byte{0, 0xff, 0xa5}) {
		t.Fatal("hex")
	}
	if decoded, ok := DecodeHex(""); !ok || len(decoded) != 0 {
		t.Fatal("empty hex")
	}
	for _, digits := range []string{"0", "0g", "+1", " 1"} {
		if _, ok := DecodeHex(digits); ok {
			t.Errorf("%q", digits)
		}
	}
	if EncodeHex([]byte{0, 0xff, 0xa5}) != "00ffa5" {
		t.Fatal("encode hex")
	}
	for text, expected := range map[string]uint64{"0": 0, "007": 7, "18446744073709551615": 1<<64 - 1} {
		if value, ok := ParseUnsigned(text); !ok || value != expected {
			t.Errorf("%q", text)
		}
	}
	for _, text := range []string{"", "-1", "+5", " 5", "5 ", "0x10", "18446744073709551616", "٥"} {
		if _, ok := ParseUnsigned(text); ok {
			t.Errorf("%q", text)
		}
	}
}

func TestOutputFilesAreCreatedExclusivelyUnlessForced(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "output.bin")
	if FileExists(path) {
		t.Fatal("exists")
	}
	file, err := OpenOutputFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	sink := NewFileSink(file)
	if _, err := sink.Write([]byte("first")); err != nil || sink.Close() != nil {
		t.Fatal("first write")
	}
	if _, err := OpenOutputFile(path, false); err == nil {
		t.Fatal("an existing file was opened without force")
	}
	if content, _ := ReadFile(path); string(content) != "first" {
		t.Fatal(string(content))
	}

	file, temporaryPath, ok := OpenTemporaryOutputFile(path, true)
	if !ok || temporaryPath != path+".tmp-000" {
		t.Fatal(temporaryPath)
	}
	secondFile, secondTemporaryPath, ok := OpenTemporaryOutputFile(path, true)
	if !ok || secondTemporaryPath != path+".tmp-001" {
		t.Fatal(secondTemporaryPath)
	}
	secondSink := NewFileSink(secondFile)
	secondSink.Abandon()
	sink = NewFileSink(file)
	if _, err := sink.Write([]byte("second")); err != nil || sink.Close() != nil {
		t.Fatal("second write")
	}
	if !FilesAreSame(path, path) || !FilesAreSame(path, filepath.Join(directory, ".", "output.bin")) ||
		FilesAreSame(path, temporaryPath) || FilesAreSame(path, path+".missing") {
		t.Fatal("FilesAreSame")
	}
	if err := os.Link(path, path+".link"); err == nil && !FilesAreSame(path, path+".link") {
		t.Fatal("hard link")
	}
	if err := ReplaceFile(temporaryPath, path); err != nil {
		t.Fatal(err)
	}
	if content, _ := ReadFile(path); string(content) != "second" {
		t.Fatal(string(content))
	}
	forced, err := OpenOutputFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	_ = forced.Close()
	if content, _ := ReadFile(path); len(content) != 0 {
		t.Fatal("not truncated")
	}
}

// The previous payload file is moved aside to a new name, reserved by an empty file that the renaming replaces.
func TestMoveFileAsideUsesANewName(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "out.crypt.json.payload")
	if err := os.WriteFile(path, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".old-000", []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	backupPath, ok := MoveFileAside(path)
	if !ok || backupPath != path+".old-001" {
		t.Fatalf("%q %v", backupPath, ok)
	}
	if FileExists(path) {
		t.Fatal("still at its path")
	}
	if content, _ := ReadFile(backupPath); string(content) != "previous" {
		t.Fatal(string(content))
	}
	if content, _ := ReadFile(path + ".old-000"); string(content) != "other" {
		t.Fatal("an existing file was replaced")
	}
	if _, ok := MoveFileAside(path); ok {
		t.Fatal("a missing file was moved aside")
	}
	if FileExists(path + ".old-002") {
		t.Fatal("the reserved name of a failed move is left")
	}
	if err := RemoveFile(backupPath); err != nil || FileExists(backupPath) {
		t.Fatal("RemoveFile")
	}
}

// A file cannot replace a directory, which is left as it is.
func TestReplaceFileRefusesADirectoryDestination(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(directory, "source")
	destination := filepath.Join(directory, "destination")
	if err := os.WriteFile(source, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(destination, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFile(source, destination); err == nil {
		t.Fatal("a directory was replaced")
	}
	if information, err := os.Stat(destination); err != nil || !information.IsDir() || !FileExists(source) {
		t.Fatal("files changed")
	}
}

// On POSIX systems, a temporary output file has the permission bits of the regular file it replaces, whatever the
// umask, and the default ones otherwise.
func TestTemporaryOutputFilesKeepThePermissionsOfTheReplacedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits on Windows")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "out.crypt.json")
	file, temporaryPath, ok := OpenTemporaryOutputFile(path, true)
	if !ok {
		t.Fatal("temporary file")
	}
	_ = file.Close()
	information, _ := os.Stat(temporaryPath)
	defaultPermissions := information.Mode().Perm()
	if defaultPermissions&^defaultOutputPermissions != 0 {
		t.Fatalf("default permissions %v", defaultPermissions)
	}
	for _, permissions := range []os.FileMode{0o600, 0o640, 0o664, 0o666, 0o700} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, permissions); err != nil {
			t.Fatal(err)
		}
		file, temporaryPath, ok := OpenTemporaryOutputFile(path, true)
		if !ok {
			t.Fatal("temporary file")
		}
		_ = file.Close()
		if information, _ := os.Stat(temporaryPath); information.Mode().Perm() != permissions {
			t.Fatalf("%v, expected %v", information.Mode().Perm(), permissions)
		}
		_ = os.Remove(temporaryPath)
	}
}

// Without --force, nothing is replaced: on POSIX systems, the temporary file has the default permissions narrowed by
// the umask, whatever the permissions of an existing file at the final path.
func TestTemporaryOutputFilesWithoutForceHaveTheDefaultPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits on Windows")
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "out.crypt.json")
	file, temporaryPath, ok := OpenTemporaryOutputFile(path, false)
	if !ok || temporaryPath != path+".tmp-000" {
		t.Fatal("temporary file")
	}
	_ = file.Close()
	information, _ := os.Stat(temporaryPath)
	defaultPermissions := information.Mode().Perm()
	for _, permissions := range []os.FileMode{0o600, 0o666, 0o700} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, permissions); err != nil {
			t.Fatal(err)
		}
		file, temporaryPath, ok := OpenTemporaryOutputFile(path, false)
		if !ok {
			t.Fatal("temporary file")
		}
		_ = file.Close()
		if information, _ := os.Stat(temporaryPath); information.Mode().Perm() != defaultPermissions {
			t.Fatalf("%v, expected %v", information.Mode().Perm(), defaultPermissions)
		}
		_ = os.Remove(temporaryPath)
	}
}

// A sibling name taken by a symbolic link to nothing is skipped, the link being left as it is (GO-3): the search
// goes on whenever the creation fails because the name exists.
func TestSiblingNamesTakenByDanglingLinksAreSkipped(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "out.crypt.cbor")
	linkPath := path + ".tmp-000"
	targetPath := filepath.Join(directory, "missing")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Skipf("symbolic links cannot be created: %v", err)
	}
	for _, isForced := range []bool{false, true} {
		file, temporaryPath, ok := OpenTemporaryOutputFile(path, isForced)
		if !ok || temporaryPath != path+".tmp-001" {
			t.Fatalf("forced %v: %q, %v", isForced, temporaryPath, ok)
		}
		_ = file.Close()
		_ = os.Remove(temporaryPath)
		if target, err := os.Readlink(linkPath); err != nil || target != targetPath {
			t.Fatalf("the link changed: %q, %v", target, err)
		}
		if FileExists(targetPath) {
			t.Fatal("the target of the link was created")
		}
	}
}

// checkEmptyDirectory fails the test unless path is a directory with nothing in it.
func checkEmptyDirectory(t *testing.T, path string) {
	t.Helper()
	if information, err := os.Lstat(path); err != nil || !information.IsDir() {
		t.Fatalf("%s is no longer a directory: %v", path, err)
	}
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
		t.Fatalf("%s changed: %v, %v", path, entries, err)
	}
}

// A sibling name taken by a directory is skipped on every system, the directory being left as it is, empty (CLI
// specification section 3.6, step 1): on Windows, the exclusive creation over a directory fails with "is a
// directory", not with "file exists" (GO-PAR-1).
func TestSiblingNamesTakenByDirectoriesAreSkipped(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "out.crypt.cbor.payload")
	for _, name := range []string{path + ".tmp-000", path + ".old-000"} {
		if err := os.Mkdir(name, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, isForced := range []bool{false, true} {
		file, temporaryPath, ok := OpenTemporaryOutputFile(path, isForced)
		if !ok || temporaryPath != path+".tmp-001" {
			t.Fatalf("forced %v: %q, %v", isForced, temporaryPath, ok)
		}
		_ = file.Close()
		_ = os.Remove(temporaryPath)
		checkEmptyDirectory(t, path+".tmp-000")
	}
	if err := os.WriteFile(path, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	backupPath, ok := MoveFileAside(path)
	if !ok || backupPath != path+".old-001" {
		t.Fatalf("%q %v", backupPath, ok)
	}
	if content, _ := ReadFile(backupPath); string(content) != "previous" || FileExists(path) {
		t.Fatal("not moved aside")
	}
	checkEmptyDirectory(t, path+".old-000")
}

// On Windows, the read-only test reads the attributes of the name itself: a symbolic link to a read-only file, or to
// a directory, is not read-only, so that it is replaced like the C tool does (GO-PAR-2).
func TestReadOnlyTestDoesNotFollowSymbolicLinksOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("no read-only files on POSIX systems")
	}
	directory := t.TempDir()
	readOnlyPath := filepath.Join(directory, "read-only")
	if err := os.WriteFile(readOnlyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readOnlyPath, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(readOnlyPath, 0o644)
	if !FileIsReadOnly(readOnlyPath) {
		t.Fatal("read-only file")
	}
	fileLinkPath := filepath.Join(directory, "link to file")
	if err := os.Symlink(readOnlyPath, fileLinkPath); err != nil {
		t.Skipf("symbolic links cannot be created: %v", err)
	}
	directoryLinkPath := filepath.Join(directory, "link to directory")
	if err := os.Symlink(directory, directoryLinkPath); err != nil {
		t.Fatal(err)
	}
	if FileIsReadOnly(fileLinkPath) {
		t.Error("link to a read-only file")
	}
	if FileIsReadOnly(directoryLinkPath) {
		t.Error("link to a directory")
	}
}

// Only Windows has read-only files that cannot be replaced; directories and missing files are not such files.
func TestReadOnlyFilesAreSeenOnWindowsOnly(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "file")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if FileIsReadOnly(path) || FileIsReadOnly(directory) || FileIsReadOnly(path+".missing") {
		t.Fatal("writable file")
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o644)
	if FileIsReadOnly(path) != (runtime.GOOS == "windows") {
		t.Fatal("read-only file")
	}
}

func TestDirectoryOfAFileIsSynchronized(t *testing.T) {
	directory := t.TempDir()
	if err := SyncDirectoryOfFile(filepath.Join(directory, "file")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := SyncDirectoryOfFile(filepath.Join(directory, "missing", "file")); err == nil {
			t.Fatal("a missing directory was synchronized")
		}
	}
}

// On POSIX systems, a directory which cannot be opened for lack of permission (a 0300 drop box) has nothing to
// synchronize.
func TestDirectoryThatCannotBeOpenedHasNothingToSynchronize(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directories are not synchronized on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can open any directory")
	}
	directory := filepath.Join(t.TempDir(), "box")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(directory, 0o700)
	if err := os.Chmod(directory, 0o300); err != nil {
		t.Fatal(err)
	}
	if err := SyncDirectoryOfFile(filepath.Join(directory, "file")); err != nil {
		t.Fatal(err)
	}
}
