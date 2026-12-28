// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package main

// The --format flightbox output (sections 3.3 to 3.8 of the command-line specification, capability
// go-flightbox-encryptor, requirement "Flightbox file output of the Go host tools"): one file, written through its
// temporary name, existing outputs refused or replaced, a file appearing during the run left as it is, and no
// temporary file left by a failure.

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	flightboxFileName = "out.flightbox"
	temporaryFileName = "out.flightbox~"
)

var flightboxFileLabel = []byte{0xD9, 0xD9, 0xF8, 0xDA, 0x57, 0x41, 0x43, 0x53, 0x43, 0x42, 0x4F, 0x52}

func flightboxArguments(extraArguments ...string) []string {
	return encryptionArguments(append([]string{"--format", "flightbox"}, extraArguments...)...)
}

func checkFlightboxFile(t *testing.T, directory string) []byte {
	t.Helper()
	content := readFile(t, filepath.Join(directory, flightboxFileName))
	if !bytes.HasPrefix(content, flightboxFileLabel) {
		t.Fatal("no flightbox file label")
	}
	return content
}

func TestFlightboxFormatWritesASingleFile(t *testing.T) {
	for _, extraArguments := range [][]string{nil, {"--bundle"}, {"-o", "out.FLIGHTBOX"}, {"-o", "out.crypt"},
		{"--chunk-size", "7"}} {
		directory := prepareDirectory(t)
		arguments := encryptionArguments("--format", "FlightBox")
		arguments = append(arguments, extraArguments...)
		run := runCommand(t, directory, nil, arguments...)
		if run.exitCode != 0 || run.stdout != flightboxFileName+"\n" || run.stderr != "" {
			t.Fatalf("%v: exit code %d, stdout %q, stderr %q", extraArguments, run.exitCode, run.stdout, run.stderr)
		}
		checkFlightboxFile(t, directory)
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
			"profile.cbor"}) {
			t.Fatalf("%v: files %v", extraArguments, files)
		}
	}
	// The last --format wins
	directory := prepareDirectory(t)
	run := runCommand(t, directory, nil, flightboxArguments("--format", "cbor")...)
	if run.exitCode != 0 || run.stdout != "out.crypt.cbor\nout.crypt.cbor.payload\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	// A payload file next to the flightbox file is neither refused nor deleted
	directory = prepareDirectory(t)
	writeFile(t, filepath.Join(directory, flightboxFileName+".payload"), []byte("unrelated"))
	if run := runCommand(t, directory, nil, flightboxArguments("--bundle", "--force")...); run.exitCode != 0 {
		t.Fatalf("exit code %d, stderr %q", run.exitCode, run.stderr)
	}
	if string(readFile(t, filepath.Join(directory, flightboxFileName+".payload"))) != "unrelated" {
		t.Fatal("the payload file changed")
	}
}

func TestFlightboxFormatUsage(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, nil, encryptionArguments("--format", "xml")...)
	if run.exitCode != 2 || !strings.HasPrefix(run.stderr, "Error: unknown format xml (json, cbor or flightbox)\n") {
		t.Fatalf("exit code %d, stderr %q", run.exitCode, run.stderr)
	}
	run = runCommand(t, directory, nil, "--help")
	if run.exitCode != 0 || !strings.Contains(run.stdout, "--format json|cbor|flightbox") ||
		!strings.HasSuffix(run.stdout, "Formats of this build: json cbor flightbox\n") {
		t.Fatalf("exit code %d, stdout %q", run.exitCode, run.stdout)
	}
	run = runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-o", ".FlightBox", "--format", "flightbox")
	checkFailure(t, run, "Error: invalid output basename\n")
}

// Without --force, an existing flightbox file, then an existing temporary file, are refused, and left as they are.
func TestFlightboxFormatRefusesExistingOutputs(t *testing.T) {
	for _, existingNames := range [][]string{{flightboxFileName}, {temporaryFileName},
		{flightboxFileName, temporaryFileName}} {
		directory := prepareDirectory(t)
		for _, name := range existingNames {
			writeFile(t, filepath.Join(directory, name), []byte("previous"))
		}
		run := runCommand(t, directory, nil, flightboxArguments()...)
		checkFailure(t, run, "Error: "+existingNames[0]+" already exists (use --force to overwrite it)\n")
		for _, name := range existingNames {
			if string(readFile(t, filepath.Join(directory, name))) != "previous" {
				t.Fatalf("%s changed", name)
			}
		}
	}
}

// Outputs that are input files are refused, even with --force: the flightbox file, then the temporary file.
func TestFlightboxFormatRefusesOutputsThatAreInputs(t *testing.T) {
	for _, inputName := range []string{"x.flightbox", "x.flightbox~"} {
		directory := prepareDirectory(t)
		writeFile(t, filepath.Join(directory, inputName), []byte("payload"))
		run := runCommand(t, directory, nil, inputName, "-p", "profile.cbor", "-o", "x", "--format", "flightbox",
			"--force")
		checkFailure(t, run, "Error: the output file "+inputName+" is the input file\n")
		if string(readFile(t, filepath.Join(directory, inputName))) != "payload" {
			t.Fatalf("%s changed", inputName)
		}
	}
}

// With --force, a leftover temporary file is deleted, and the flightbox file replaced.
func TestFlightboxFormatForcedRunReplacesTheFlightboxFile(t *testing.T) {
	directory := prepareDirectory(t)
	writeFile(t, filepath.Join(directory, flightboxFileName), []byte("previous"))
	writeFile(t, filepath.Join(directory, temporaryFileName), []byte("leftover"))
	run := runCommand(t, directory, nil, flightboxArguments("--force")...)
	if run.exitCode != 0 || run.stdout != flightboxFileName+"\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	checkFlightboxFile(t, directory)
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// A creation refused by the library (here, metadata that is not a map) neither creates nor deletes a file, even the
// leftover temporary file of a forced run.
func TestFlightboxFormatRefusedCreationTouchesNoFile(t *testing.T) {
	directory := prepareDirectory(t)
	writeFile(t, filepath.Join(directory, "metadata.cbor"), []byte{0x81, 0x01}) // [1]
	writeFile(t, filepath.Join(directory, temporaryFileName), []byte("leftover"))
	run := runCommand(t, directory, nil, flightboxArguments("--force", "-m", "metadata.cbor")...)
	checkFailure(t, run, "Error: cryptainer creation failed: ")
	if string(readFile(t, filepath.Join(directory, temporaryFileName))) != "leftover" {
		t.Fatal("the leftover temporary file changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", "metadata.cbor",
		temporaryFileName, "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// An input that cannot be read (a directory) fails the run after the creation of the temporary file, which is
// deleted; the previous flightbox file is kept.
func TestFlightboxFormatFailingInputKeepsThePreviousFile(t *testing.T) {
	directory := prepareDirectory(t)
	if err := os.Mkdir(filepath.Join(directory, "input"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(directory, flightboxFileName), []byte("previous"))
	run := runCommand(t, directory, nil, "input", "-p", "profile.cbor", "-o", "out", "--format", "flightbox",
		"--force")
	checkFailure(t, run, "Error: cannot read the input file input\n")
	if string(readFile(t, filepath.Join(directory, flightboxFileName))) != "previous" {
		t.Fatal("the previous flightbox file changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input", "input.bin", flightboxFileName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// Scenario "Rename without replacement" of the tool: a flightbox file created by another process during the run is
// left as it is, and the temporary file deleted.
func TestFlightboxFormatDoesNotReplaceAFileAppearingDuringTheRun(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, []string{"appear " + flightboxFileName}, flightboxArguments()...)
	checkFailure(t, run, "Error: "+flightboxFileName+" already exists (use --force to overwrite it)\n")
	if string(readFile(t, filepath.Join(directory, flightboxFileName))) != "other" {
		t.Fatal("the other file changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

func TestFlightboxFormatRenamingFailures(t *testing.T) {
	// Without --force
	directory := prepareDirectory(t)
	run := runCommand(t, directory, []string{"rename " + temporaryFileName + " " + flightboxFileName},
		flightboxArguments()...)
	checkFailure(t, run, "Error: cannot rename "+temporaryFileName+" to "+flightboxFileName+"\n")
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
	// With --force
	directory = prepareDirectory(t)
	writeFile(t, filepath.Join(directory, flightboxFileName), []byte("previous"))
	run = runCommand(t, directory, []string{"replace " + temporaryFileName + " " + flightboxFileName},
		flightboxArguments("--force")...)
	checkFailure(t, run, "Error: cannot replace "+flightboxFileName+"\n")
	if string(readFile(t, filepath.Join(directory, flightboxFileName))) != "previous" {
		t.Fatal("the previous flightbox file changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// A directory which cannot be synchronized fails the run, with or without --force, the flightbox file being kept.
func TestFlightboxFormatDirectoryThatCannotBeSynchronizedFailsTheRun(t *testing.T) {
	for _, extraArguments := range [][]string{nil, {"--force"}} {
		directory := prepareDirectory(t)
		run := runCommand(t, directory, []string{"sync-directory " + flightboxFileName},
			flightboxArguments(extraArguments...)...)
		checkFailure(t, run, "Error: cannot synchronize the directory of "+flightboxFileName+"\n")
		checkFlightboxFile(t, directory)
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
			"profile.cbor"}) {
			t.Fatalf("%v: files %v", extraArguments, files)
		}
	}
}

// With --force, the flightbox file keeps the permission bits of the regular file it replaces (POSIX systems); on
// Windows, a read-only flightbox file is refused, and so is a read-only leftover temporary file (GO-2), reported
// once, without the line of the creation failure.
func TestFlightboxFormatForcedRunKeepsPermissionsOrRefusesReadOnlyFiles(t *testing.T) {
	directory := prepareDirectory(t)
	path := filepath.Join(directory, flightboxFileName)
	writeFile(t, path, []byte("previous"))
	if runtime.GOOS == "windows" {
		leftoverDirectory := prepareDirectory(t)
		leftoverPath := filepath.Join(leftoverDirectory, temporaryFileName)
		writeFile(t, leftoverPath, []byte("leftover"))
		if err := os.Chmod(leftoverPath, 0o444); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(leftoverPath, 0o644)
		leftoverRun := runCommand(t, leftoverDirectory, nil, flightboxArguments("--force")...)
		checkFailure(t, leftoverRun)
		if leftoverRun.stderr != "Error: cannot replace "+temporaryFileName+" (read-only file)\n" {
			t.Fatalf("stderr %q", leftoverRun.stderr)
		}
		if string(readFile(t, leftoverPath)) != "leftover" {
			t.Fatal("the read-only leftover changed")
		}
		if files := listFiles(t, leftoverDirectory); !slices.Equal(files, []string{"input.bin", temporaryFileName,
			"profile.cbor"}) {
			t.Fatalf("files %v", files)
		}
		if err := os.Chmod(path, 0o444); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(path, 0o644)
		run := runCommand(t, directory, nil, flightboxArguments("--force")...)
		checkFailure(t, run, "Error: cannot replace "+flightboxFileName+" (read-only file)\n")
		if string(readFile(t, path)) != "previous" {
			t.Fatal("the read-only file changed")
		}
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
			"profile.cbor"}) {
			t.Fatalf("files %v", files)
		}
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if run := runCommand(t, directory, nil, flightboxArguments("--force")...); run.exitCode != 0 {
		t.Fatalf("exit code %d, stderr %q", run.exitCode, run.stderr)
	}
	information, err := os.Stat(path)
	if err != nil || information.Mode().Perm() != 0o600 {
		t.Fatalf("permissions %v, %v", information.Mode().Perm(), err)
	}
	checkFlightboxFile(t, directory)
}

// On Windows, a symbolic link at the leftover temporary file to a read-only file is removed with --force, its target
// being left as it is: the read-only test reads the attributes of the link itself, as the C tool does (CLI
// specification section 3.4, step 7; GO-PAR-2).
func TestFlightboxFormatForcedRunRemovesALeftoverLinkToAReadOnlyFileOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("no read-only files on POSIX systems")
	}
	directory := prepareDirectory(t)
	targetPath := prepareLinkToReadOnlyFile(t, directory, temporaryFileName)
	run := runCommand(t, directory, nil, flightboxArguments("--force")...)
	if run.exitCode != 0 || run.stdout != flightboxFileName+"\n" || run.stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	checkFlightboxFile(t, directory)
	checkReadOnlyTargetKept(t, targetPath)
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", flightboxFileName,
		"profile.cbor", "read-only target"}) {
		t.Fatalf("files %v", files)
	}
}
