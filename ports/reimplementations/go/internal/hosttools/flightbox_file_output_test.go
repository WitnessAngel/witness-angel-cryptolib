// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

// The file layer of flightbox files (section 11.3 of the flightbox file format specification): the renaming without
// replacement, by the call of the system and by its fallbacks, the flightbox file paths, the temporary file with the
// permissions of the replaced file, and the output created at its first write.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func checkTestFile(t *testing.T, path, expected string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil || string(content) != expected {
		t.Fatalf("%s: %q, %v", path, content, err)
	}
}

func directoryNames(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestRenameWithoutReplacement(t *testing.T) {
	for name, rename := range map[string]func(string, string) error{
		"system call":       RenameWithoutReplacement,
		"link then unlink":  linkThenUnlink,
		"check then rename": checkThenRename,
	} {
		directory := t.TempDir()
		source, destination := filepath.Join(directory, "a~"), filepath.Join(directory, "a")
		writeTestFile(t, source, "new")
		writeTestFile(t, destination, "other")
		if err := rename(source, destination); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("%s: over a file: %v", name, err)
		}
		checkTestFile(t, source, "new")
		checkTestFile(t, destination, "other")
		// A symbolic link counts as existing, even dangling
		if runtime.GOOS != "windows" {
			link := filepath.Join(directory, "link")
			if err := os.Symlink(filepath.Join(directory, "missing"), link); err != nil {
				t.Fatal(err)
			}
			if err := rename(source, link); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("%s: over a dangling link: %v", name, err)
			}
			_ = os.Remove(link)
		}
		_ = os.Remove(destination)
		if err := rename(source, destination); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		checkTestFile(t, destination, "new")
		if names := directoryNames(t, directory); !slices.Equal(names, []string{"a"}) {
			t.Fatalf("%s: files %v", name, names)
		}
	}
}

func TestFlightboxFilePaths(t *testing.T) {
	for basename, expected := range map[string]string{"clip.mp4": "clip.mp4.flightbox", "Clip.FLIGHTBOX": "Clip.flightbox",
		"dir/clip.crypt.json": "dir/clip.flightbox", "clip.flightbox~": "clip.flightbox~.flightbox"} {
		if path, ok := BuildFlightboxFilePath(basename); !ok || path != expected {
			t.Errorf("%s: %q", basename, path)
		}
	}
	for _, basename := range []string{"", ".flightbox", "dir/", "dir\\", "dir/.FlightBox"} {
		if path, ok := BuildFlightboxFilePath(basename); ok {
			t.Errorf("%q: %q", basename, path)
		}
	}
	if path, ok := BuildCryptainerPath("clip.flightbox", common.FormatCBOR); !ok || path != "clip.crypt.cbor" {
		t.Errorf("cryptainer path of a flightbox basename: %q", path)
	}
}

func TestColonsInOutputFileNamesAreRefusedOnWindows(t *testing.T) {
	// "name:stream" names an NTFS alternate data stream, "C:clip" a path relative to the current directory of a drive
	// (CLI specification section 3.3, step 3); a colon is an ordinary character elsewhere
	for _, basename := range []string{"ab:c", "rec_20:43.flightbox", "name:stream:$DATA", "C:clip", "dir/ab:c"} {
		stem := strings.TrimSuffix(basename, ".flightbox")
		path, ok := BuildFlightboxFilePath(basename)
		if ok == (runtime.GOOS == "windows") || (ok && path != stem+".flightbox") {
			t.Errorf("%q: %q, %v", basename, path, ok)
		}
		path, ok = BuildCryptainerPath(basename, common.FormatExtendedJSON)
		if ok == (runtime.GOOS == "windows") || (ok && path != stem+".crypt.json") {
			t.Errorf("cryptainer path of %q: %q, %v", basename, path, ok)
		}
	}
	if path, ok := BuildFlightboxFilePath("di:r/clip"); !ok || path != "di:r/clip.flightbox" {
		t.Errorf("colon in the directory part: %q", path) // Left to the system
	}
	if runtime.GOOS == "windows" {
		if path, ok := BuildFlightboxFilePath(`dir\ab:c`); ok {
			t.Errorf("%q", path)
		}
		for _, basename := range []string{`C:\records\clip`, `\\?\C:\records\clip`} {
			if path, ok := BuildFlightboxFilePath(basename); !ok || path != basename+".flightbox" {
				t.Errorf("%q: %q", basename, path)
			}
		}
	}
}

func TestFlightboxTemporaryFileIsCreatedExclusively(t *testing.T) {
	directory := t.TempDir()
	finalPath := filepath.Join(directory, "clip.flightbox")
	temporaryPath := finalPath + TemporaryFileSuffix
	writeTestFile(t, temporaryPath, "leftover")
	if _, err := CreateFlightboxTemporaryFile(temporaryPath, finalPath); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("over a leftover file: %v", err)
	}
	checkTestFile(t, temporaryPath, "leftover")
	_ = os.Remove(temporaryPath)
	if runtime.GOOS == "windows" {
		return
	}
	// The permission bits of the regular file replaced
	writeTestFile(t, finalPath, "previous")
	if err := os.Chmod(finalPath, 0o640); err != nil {
		t.Fatal(err)
	}
	file, err := CreateFlightboxTemporaryFile(temporaryPath, finalPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if information, err := os.Stat(temporaryPath); err != nil || information.Mode().Perm() != 0o640 {
		t.Fatalf("permissions %v, %v", information.Mode().Perm(), err)
	}
}

func TestFlightboxFileOutputCreatesTheFileAtItsFirstWrite(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "clip.flightbox~")
	createCount := 0
	output := NewFlightboxFileOutput(path, func(path string) (*os.File, error) {
		createCount++
		return OpenOutputFile(path, false)
	})
	// Nothing to sync, flush nor close before the first write, and no file
	if output.Sync() != nil || output.Flush() != nil || output.IsCreated() || output.Path() != path {
		t.Fatal("before the first write")
	}
	if names := directoryNames(t, directory); len(names) != 0 {
		t.Fatalf("files %v", names)
	}
	if _, err := output.Write([]byte("head")); err != nil || !output.IsCreated() || createCount != 1 {
		t.Fatalf("first write: %v", err)
	}
	if _, err := output.Write([]byte(" chunk")); err != nil || createCount != 1 {
		t.Fatalf("second write: %v", err)
	}
	checkTestFile(t, path, "") // Buffered
	if err := output.Flush(); err != nil {
		t.Fatal(err)
	}
	checkTestFile(t, path, "head chunk")
	if _, err := output.Write([]byte(" tail")); err != nil {
		t.Fatal(err)
	}
	if err := output.Sync(); err != nil {
		t.Fatal(err)
	}
	checkTestFile(t, path, "head chunk tail")
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := output.Write([]byte("more")); err == nil || output.Sync() == nil || output.Close() != nil {
		t.Fatal("after closing")
	}
	output.Abandon()

	// A creation failure is returned by the first write; Abandon drops what is buffered
	output = NewFlightboxFileOutput(path, func(path string) (*os.File, error) { return OpenOutputFile(path, false) })
	if _, err := output.Write([]byte("x")); !errors.Is(err, fs.ErrExist) || output.IsCreated() {
		t.Fatalf("over an existing file: %v", err)
	}
	abandonedPath := filepath.Join(directory, "abandoned")
	output = NewFlightboxFileOutput(abandonedPath, func(path string) (*os.File, error) {
		return OpenOutputFile(path, false)
	})
	if _, err := output.Write([]byte("buffered")); err != nil {
		t.Fatal(err)
	}
	output.Abandon()
	checkTestFile(t, abandonedPath, "")
}
