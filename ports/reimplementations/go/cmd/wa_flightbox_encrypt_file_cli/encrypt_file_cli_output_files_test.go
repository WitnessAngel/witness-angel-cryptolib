// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package main

// Output files of the command, as the fixed C and Rust tools handle them (design.md, alignment with the pending C
// and Rust fixes): forced replacement moving the previous payload aside and putting it back, --bundle minding the
// payload file of a previous offloaded cryptainer, permissions kept on POSIX systems, read-only and open files on
// Windows, the payload file created once the encryptor exists. The test binary runs as the command when
// runAsCommandVariable is set, with the file operations named in failingOperationsVariable made to fail.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

const (
	runAsCommandVariable      = "WA_FLIGHTBOX_ENCRYPT_FILE_CLI_TEST_RUN_AS_COMMAND"
	failingOperationsVariable = "WA_FLIGHTBOX_ENCRYPT_FILE_CLI_TEST_FAILING_OPERATIONS"
	cryptainerName            = "out.crypt.json"
	payloadName               = "out.crypt.json.payload"
)

func TestMain(m *testing.M) {
	if os.Getenv(runAsCommandVariable) == "1" {
		makeOperationsFail(strings.Split(os.Getenv(failingOperationsVariable), "|"))
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// makeOperationsFail makes fail the file operations named "replace SOURCE DESTINATION", "move-aside FILE",
// "remove FILE", "sync-directory FILE" and "rename SOURCE DESTINATION" (the renaming of a flightbox file without
// --force), by base names; "appear FILE" creates FILE just before that renaming.
func makeOperationsFail(failingOperations []string) {
	injectedFailure := errors.New("injected failure")
	isFailing := func(operation string, paths ...string) bool {
		for _, path := range paths {
			operation += " " + filepath.Base(path)
		}
		return slices.Contains(failingOperations, operation)
	}
	originalReplaceFile, originalMoveFileAside := replaceFile, moveFileAside
	originalRemoveFile, originalSyncDirectoryOfFile := removeFile, syncDirectoryOfFile
	replaceFile = func(sourcePath, destinationPath string) error {
		if isFailing("replace", sourcePath, destinationPath) {
			return injectedFailure
		}
		return originalReplaceFile(sourcePath, destinationPath)
	}
	moveFileAside = func(path string) (string, bool) {
		if isFailing("move-aside", path) {
			return "", false
		}
		return originalMoveFileAside(path)
	}
	removeFile = func(path string) error {
		if isFailing("remove", path) {
			return injectedFailure
		}
		return originalRemoveFile(path)
	}
	syncDirectoryOfFile = func(path string) error {
		if isFailing("sync-directory", path) {
			return injectedFailure
		}
		return originalSyncDirectoryOfFile(path)
	}
	originalRenameWithoutReplacement := renameWithoutReplacement
	renameWithoutReplacement = func(sourcePath, destinationPath string) error {
		if isFailing("rename", sourcePath, destinationPath) {
			return injectedFailure
		}
		if isFailing("appear", destinationPath) { // Another process creates the file during the run
			if err := os.WriteFile(destinationPath, []byte("other"), 0o644); err != nil {
				return err
			}
		}
		return originalRenameWithoutReplacement(sourcePath, destinationPath)
	}
}

type commandRun struct {
	exitCode       int
	stdout, stderr string
}

func runCommand(t *testing.T, directory string, failingOperations []string, arguments ...string) commandRun {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(executable, arguments...)
	command.Dir = directory
	command.Env = append(os.Environ(), runAsCommandVariable+"=1",
		failingOperationsVariable+"="+strings.Join(failingOperations, "|"))
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	run := commandRun{}
	if err := command.Run(); err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatal(err)
		}
		run.exitCode = exitError.ExitCode()
	}
	run.stdout, run.stderr = stdout.String(), stderr.String()
	return run
}

var validProfileCBOR []byte

// prepareDirectory writes an input file and a valid device profile into a new directory.
func prepareDirectory(t *testing.T) string {
	t.Helper()
	if validProfileCBOR == nil {
		samples, err := testsupport.LoadDeviceProfileSamples()
		if err != nil {
			t.Fatal(err)
		}
		for _, sample := range samples {
			if sample.Name == "minimal_rsa_authenticator" {
				validProfileCBOR = sample.CBOR
			}
		}
	}
	directory := t.TempDir()
	writeFile(t, filepath.Join(directory, "input.bin"), bytes.Repeat([]byte("first recording "), 100))
	writeFile(t, filepath.Join(directory, "profile.cbor"), validProfileCBOR)
	return directory
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func listFiles(t *testing.T, directory string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names // Sorted by name
}

func encryptionArguments(extraArguments ...string) []string {
	return append([]string{"input.bin", "-p", "profile.cbor", "-o", "out"}, extraArguments...)
}

// previousOutputs are the files of a first offloaded run, the input being then made longer, so that the outputs of
// a second run differ.
type previousOutputs struct {
	cryptainer, payload []byte
	files               []string
}

func preparePreviousOutputs(t *testing.T, directory string) previousOutputs {
	t.Helper()
	run := runCommand(t, directory, nil, encryptionArguments()...)
	if run.exitCode != 0 {
		t.Fatalf("first run: %d %s", run.exitCode, run.stderr)
	}
	writeFile(t, filepath.Join(directory, "input.bin"), bytes.Repeat([]byte("second recording, longer "), 300))
	return previousOutputs{readFile(t, filepath.Join(directory, cryptainerName)),
		readFile(t, filepath.Join(directory, payloadName)), listFiles(t, directory)}
}

func (previous previousOutputs) checkKept(t *testing.T, directory string) {
	t.Helper()
	if !bytes.Equal(readFile(t, filepath.Join(directory, cryptainerName)), previous.cryptainer) {
		t.Error("the previous cryptainer changed")
	}
	if !bytes.Equal(readFile(t, filepath.Join(directory, payloadName)), previous.payload) {
		t.Error("the previous payload changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, previous.files) {
		t.Errorf("files %v, expected %v", files, previous.files)
	}
}

func checkFailure(t *testing.T, run commandRun, expectedMessages ...string) {
	t.Helper()
	if run.exitCode != 1 || run.stdout != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	for _, message := range expectedMessages {
		if !strings.Contains(run.stderr, message) {
			t.Errorf("stderr %q without %q", run.stderr, message)
		}
	}
}

func TestForcedRunReplacesBothOutputsAndLeavesNothingElse(t *testing.T) {
	directory := prepareDirectory(t)
	previous := preparePreviousOutputs(t, directory)
	run := runCommand(t, directory, nil, encryptionArguments("--force")...)
	if run.exitCode != 0 || run.stdout != cryptainerName+"\n"+payloadName+"\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if bytes.Equal(readFile(t, filepath.Join(directory, cryptainerName)), previous.cryptainer) ||
		len(readFile(t, filepath.Join(directory, payloadName))) <= len(previous.payload) {
		t.Fatal("outputs not replaced")
	}
	if files := listFiles(t, directory); !slices.Equal(files, previous.files) {
		t.Fatalf("files %v", files)
	}
}

// A directory at the cryptainer path cannot be replaced by a file: the previous payload file is put back, with and
// without --bundle; without a previous payload file, the new one is deleted.
func TestForcedRunUnableToReplaceTheCryptainerRestoresThePayload(t *testing.T) {
	for _, extraArguments := range [][]string{{"--force"}, {"--force", "--bundle"}} {
		directory := prepareDirectory(t)
		previous := preparePreviousOutputs(t, directory)
		if err := os.Remove(filepath.Join(directory, cryptainerName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(directory, cryptainerName), 0o755); err != nil {
			t.Fatal(err)
		}
		run := runCommand(t, directory, nil, encryptionArguments(extraArguments...)...)
		checkFailure(t, run, "Error: cannot replace "+cryptainerName+"\n")
		if !bytes.Equal(readFile(t, filepath.Join(directory, payloadName)), previous.payload) {
			t.Fatalf("%v: the previous payload changed", extraArguments)
		}
		if files := listFiles(t, directory); !slices.Equal(files, previous.files) {
			t.Fatalf("%v: files %v", extraArguments, files)
		}

		if err := os.Remove(filepath.Join(directory, payloadName)); err != nil {
			t.Fatal(err)
		}
		run = runCommand(t, directory, nil, encryptionArguments(extraArguments...)...)
		checkFailure(t, run, "Error: cannot replace "+cryptainerName+"\n")
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName,
			"profile.cbor"}) {
			t.Fatalf("%v: files %v without a previous payload", extraArguments, files)
		}
	}
}

// When the previous payload file cannot be put back either, nothing is deleted, and every file is named.
func TestForcedRunReportsTheFilesItCannotRestore(t *testing.T) {
	directory := prepareDirectory(t)
	previous := preparePreviousOutputs(t, directory)
	run := runCommand(t, directory, []string{"replace out.crypt.json.tmp-000 " + cryptainerName,
		"replace out.crypt.json.payload.old-000 " + payloadName}, encryptionArguments("--force")...)
	checkFailure(t, run, "Error: cannot replace "+cryptainerName+"\n"+
		"Error: cannot restore the previous state of "+payloadName+"; nothing was deleted:\n"+
		"  the previous payload file is out.crypt.json.payload.old-000\n"+
		"  the new payload file is "+payloadName+"\n"+
		"  the new cryptainer file is out.crypt.json.tmp-000\n")
	if !bytes.Equal(readFile(t, filepath.Join(directory, "out.crypt.json.payload.old-000")), previous.payload) ||
		!bytes.Equal(readFile(t, filepath.Join(directory, cryptainerName)), previous.cryptainer) {
		t.Fatal("previous files")
	}
	if len(readFile(t, filepath.Join(directory, payloadName))) <= len(previous.payload) ||
		len(readFile(t, filepath.Join(directory, "out.crypt.json.tmp-000"))) == 0 {
		t.Fatal("new files")
	}
}

// A previous payload file which cannot be moved aside is reported, and nothing changes.
func TestForcedRunUnableToMoveThePreviousPayloadAsideChangesNothing(t *testing.T) {
	directory := prepareDirectory(t)
	previous := preparePreviousOutputs(t, directory)
	run := runCommand(t, directory, []string{"move-aside " + payloadName}, encryptionArguments("--force")...)
	checkFailure(t, run, "Error: cannot replace "+payloadName+"\n")
	previous.checkKept(t, directory)
}

// The previous payload file which cannot be deleted once replaced gives a warning only.
func TestPreviousPayloadThatCannotBeDeletedGivesAWarning(t *testing.T) {
	directory := prepareDirectory(t)
	preparePreviousOutputs(t, directory)
	run := runCommand(t, directory, []string{"remove out.crypt.json.payload.old-000"},
		encryptionArguments("--force")...)
	if run.exitCode != 0 || run.stdout != cryptainerName+"\n"+payloadName+"\n" ||
		run.stderr != "Warning: cannot delete out.crypt.json.payload.old-000, the previous version of "+
			payloadName+"\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
}

// A directory which cannot be synchronized fails the run, with or without --force, the outputs being kept.
func TestDirectoryThatCannotBeSynchronizedFailsTheRun(t *testing.T) {
	for _, extraArguments := range [][]string{nil, {"--force"}} {
		directory := prepareDirectory(t)
		run := runCommand(t, directory, []string{"sync-directory " + cryptainerName},
			encryptionArguments(extraArguments...)...)
		checkFailure(t, run, "Error: cannot synchronize the directory of "+cryptainerName+"\n")
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName, payloadName,
			"profile.cbor"}) {
			t.Fatalf("%v: files %v", extraArguments, files)
		}
	}
}

// A bundled cryptainer is not left next to the payload file of a previous offloaded cryptainer of that name.
func TestBundleRunRefusesOrDeletesAnExistingPayloadFile(t *testing.T) {
	directory := prepareDirectory(t)
	previous := preparePreviousOutputs(t, directory)
	if err := os.Remove(filepath.Join(directory, cryptainerName)); err != nil {
		t.Fatal(err)
	}
	run := runCommand(t, directory, nil, encryptionArguments("--bundle")...)
	checkFailure(t, run, "Error: "+payloadName+" already exists (use --force to overwrite it)\n")
	if !bytes.Equal(readFile(t, filepath.Join(directory, payloadName)), previous.payload) {
		t.Fatal("payload changed")
	}

	writeFile(t, filepath.Join(directory, cryptainerName), previous.cryptainer)
	for range 2 { // The second time, there is nothing to delete
		run = runCommand(t, directory, nil, encryptionArguments("--bundle", "--force")...)
		if run.exitCode != 0 || run.stdout != cryptainerName+"\n" || run.stderr != "" {
			t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
		}
		if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName,
			"profile.cbor"}) {
			t.Fatalf("files %v", files)
		}
		if len(readFile(t, filepath.Join(directory, cryptainerName))) <=
			len(previous.cryptainer)+len(previous.payload) {
			t.Fatal("not a bundled cryptainer")
		}
	}
}

// The payload path of a bundled run that is one of the inputs is refused, even with --force.
func TestBundleRunNeverDeletesAnInput(t *testing.T) {
	directory := prepareDirectory(t)
	if err := os.Rename(filepath.Join(directory, "input.bin"), filepath.Join(directory, payloadName)); err != nil {
		t.Fatal(err)
	}
	input := readFile(t, filepath.Join(directory, payloadName))
	run := runCommand(t, directory, nil, payloadName, "-p", "profile.cbor", "-o", "out", "--bundle", "--force")
	checkFailure(t, run, "Error: the output file "+payloadName+" is the input file\n")
	if !bytes.Equal(readFile(t, filepath.Join(directory, payloadName)), input) {
		t.Fatal("input changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{payloadName, "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// Metadata refused at the creation of the encryptor is reported before any output file is created: the payload
// file is created once the encryptor exists, as with the fixed Rust tool.
func TestRejectedMetadataIsReportedBeforeAnyOutputIsCreated(t *testing.T) {
	directory := prepareDirectory(t)
	writeFile(t, filepath.Join(directory, "array.cbor"), []byte{0x80})
	writeFile(t, filepath.Join(directory, "map.cbor"), []byte{0xa0})
	missingDirectoryBasename := filepath.Join("missing_directory", "out")
	run := runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-m", "array.cbor", "-o",
		missingDirectoryBasename)
	checkFailure(t, run, "Error: cryptainer creation failed: ", "[WA_STATUS_INVALID_PROFILE]")
	if strings.Contains(run.stderr, "cannot create") {
		t.Fatalf("stderr %q", run.stderr)
	}
	run = runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-m", "map.cbor", "-o",
		missingDirectoryBasename)
	checkFailure(t, run, "Error: cannot create "+missingDirectoryBasename+".crypt.json.payload (temporary file)\n"+
		"  the "+missingDirectoryBasename+".crypt.json.payload.tmp-NNN files left by interrupted runs can be deleted\n")
}

// Without --force too, the outputs are written to temporary files, renamed at the end: a cryptainer which cannot be
// renamed leaves no file, the renamed payload file being deleted; when that deletion fails too, nothing is deleted,
// and the files are named.
func TestRunWithoutForceUnableToRenameTheCryptainerLeavesNoFile(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, []string{"rename out.crypt.json.tmp-000 " + cryptainerName},
		encryptionArguments()...)
	checkFailure(t, run, "Error: cannot rename out.crypt.json.tmp-000 to "+cryptainerName+"\n")
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}

	run = runCommand(t, directory, []string{"rename out.crypt.json.tmp-000 " + cryptainerName,
		"remove " + payloadName}, encryptionArguments()...)
	checkFailure(t, run, "Error: cannot rename out.crypt.json.tmp-000 to "+cryptainerName+"\n"+
		"Error: cannot restore the previous state of "+payloadName+"; nothing was deleted:\n"+
		"  the new payload file is "+payloadName+"\n"+
		"  the new cryptainer file is out.crypt.json.tmp-000\n")
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", payloadName,
		cryptainerName + ".tmp-000", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// Without --force, an output created by another process during the run is kept, the renaming refusing to replace
// it, and the new payload file is deleted; no temporary file is left.
func TestRunWithoutForceKeepsACryptainerAppearingDuringTheRun(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, []string{"appear " + cryptainerName}, encryptionArguments()...)
	checkFailure(t, run, "Error: "+cryptainerName+" already exists (use --force to overwrite it)\n")
	if string(readFile(t, filepath.Join(directory, cryptainerName))) != "other" {
		t.Fatal("the other file changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// Without --force, a leftover temporary file of an interrupted run is left as it is, the next number being used.
func TestRunWithoutForceLeavesLeftoverTemporaryFilesAlone(t *testing.T) {
	directory := prepareDirectory(t)
	writeFile(t, filepath.Join(directory, cryptainerName+".tmp-000"), []byte("leftover"))
	run := runCommand(t, directory, nil, encryptionArguments()...)
	if run.exitCode != 0 || run.stdout != cryptainerName+"\n"+payloadName+"\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if string(readFile(t, filepath.Join(directory, cryptainerName+".tmp-000"))) != "leftover" {
		t.Fatal("the leftover changed")
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName,
		payloadName, cryptainerName + ".tmp-000", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

func TestEmptyInputGivesBothOutputFiles(t *testing.T) {
	directory := prepareDirectory(t)
	writeFile(t, filepath.Join(directory, "input.bin"), nil)
	run := runCommand(t, directory, nil, encryptionArguments()...)
	if run.exitCode != 0 || run.stdout != cryptainerName+"\n"+payloadName+"\n" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cryptainerName, payloadName,
		"profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// File names outside ASCII, and outside the ANSI code page of Windows, are created, seen and replaced.
func TestOutputNamesOutsideASCII(t *testing.T) {
	directory := prepareDirectory(t)
	basename := "sortie 日本 è Ж"
	for _, extraArguments := range [][]string{nil, {"--force"}} {
		run := runCommand(t, directory, nil, append([]string{"input.bin", "-p", "profile.cbor", "-o", basename},
			extraArguments...)...)
		if run.exitCode != 0 || run.stdout != basename+".crypt.json\n"+basename+".crypt.json.payload\n" {
			t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
		}
	}
	run := runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-o", basename)
	checkFailure(t, run, basename+".crypt.json already exists")
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", "profile.cbor",
		basename + ".crypt.json", basename + ".crypt.json.payload"}) {
		t.Fatalf("files %v", files)
	}
}

// The last component of the output basename, given with -o or derived from the input, is converted to Unicode NFC
// before the suffix handling; the input is opened under its given name.
func TestOutputNamesAreInNFC(t *testing.T) {
	const nfcCafe, nfdCafe = "Caf\u00e9", "Cafe\u0301"
	directory := prepareDirectory(t)
	inputName := nfdCafe + ".bin"
	writeFile(t, filepath.Join(directory, inputName), bytes.Repeat([]byte("first recording "), 100))
	if !slices.Contains(listFiles(t, directory), inputName) {
		t.Skip("file system converting names to another normalization form")
	}
	for _, outputArguments := range [][]string{{"-o", nfdCafe + ".CRYPT"}, nil} {
		basename := nfcCafe
		if outputArguments == nil {
			basename = nfcCafe + ".bin"
		}
		run := runCommand(t, directory, nil, append([]string{inputName, "-p", "profile.cbor", "--format", "cbor"},
			outputArguments...)...)
		if run.exitCode != 0 || run.stdout != basename+".crypt.cbor\n"+basename+".crypt.cbor.payload\n" {
			t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
		}
		expectedFiles := []string{inputName, "input.bin", "profile.cbor", basename + ".crypt.cbor",
			basename + ".crypt.cbor.payload"}
		slices.Sort(expectedFiles)
		if files := listFiles(t, directory); !slices.Equal(files, expectedFiles) {
			t.Fatalf("files %q", files)
		}
		for _, name := range []string{basename + ".crypt.cbor", basename + ".crypt.cbor.payload"} {
			if err := os.Remove(filepath.Join(directory, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An argument that is not valid Unicode is refused before anything is done: invalid UTF-8 on POSIX systems, and on
// Windows an unpaired surrogate, which Go gives in WTF-8 (here "\xed\xa0\x80", U+D800, passed to the child process
// as such), and which would otherwise name another file.
func TestArgumentsThatAreNotValidUnicodeAreRefused(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-o", "out\xed\xa0\x80")
	if run.exitCode != 2 || run.stdout != "" ||
		!strings.HasPrefix(run.stderr, "Error: the arguments are not valid Unicode\nUsage: ") {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}

// A private output does not become readable by others when replaced, whatever the umask (POSIX systems).
func TestForcedRunKeepsPermissionsOfReplacedOutputs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits on Windows")
	}
	for _, permissions := range []os.FileMode{0o600, 0o640, 0o664} {
		directory := prepareDirectory(t)
		preparePreviousOutputs(t, directory)
		defaultInformation, err := os.Stat(filepath.Join(directory, cryptainerName))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{cryptainerName, payloadName} {
			if err := os.Chmod(filepath.Join(directory, name), permissions); err != nil {
				t.Fatal(err)
			}
		}
		run := runCommand(t, directory, nil, encryptionArguments("--force")...)
		if run.exitCode != 0 {
			t.Fatal(run.stderr)
		}
		for _, name := range []string{cryptainerName, payloadName} {
			if information, err := os.Stat(filepath.Join(directory, name)); err != nil ||
				information.Mode().Perm() != permissions {
				t.Fatalf("%s: %v %v, expected %v", name, information.Mode(), err, permissions)
			}
		}
		// A file which replaces nothing has the default permissions
		if err := os.Remove(filepath.Join(directory, payloadName)); err != nil {
			t.Fatal(err)
		}
		run = runCommand(t, directory, nil, encryptionArguments("--force")...)
		if run.exitCode != 0 {
			t.Fatal(run.stderr)
		}
		cryptainerInformation, _ := os.Stat(filepath.Join(directory, cryptainerName))
		payloadInformation, _ := os.Stat(filepath.Join(directory, payloadName))
		if cryptainerInformation.Mode().Perm() != permissions ||
			payloadInformation.Mode().Perm() != defaultInformation.Mode().Perm() {
			t.Fatalf("%v %v", cryptainerInformation.Mode(), payloadInformation.Mode())
		}
	}
}

// On Windows, a previous output that is open (without sharing for deletion) or read-only cannot be replaced: it is
// reported, and the previous outputs are kept as they were, then replaced once unlocked.
func TestForcedRunKeepsPreviousOutputsLockedOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("open files and read-only files can be replaced on POSIX systems")
	}
	for _, lockedName := range []string{cryptainerName, payloadName} {
		for _, lock := range []string{"open", "read-only"} {
			directory := prepareDirectory(t)
			previous := preparePreviousOutputs(t, directory)
			lockedPath := filepath.Join(directory, lockedName)
			var run commandRun
			expectedMessage := "Error: cannot replace " + lockedName + "\n"
			if lock == "open" {
				file, err := os.Open(lockedPath) // Shared for reading and writing only
				if err != nil {
					t.Fatal(err)
				}
				run = runCommand(t, directory, nil, encryptionArguments("--force")...)
				_ = file.Close()
			} else {
				expectedMessage = "Error: cannot replace " + lockedName + " (read-only file)\n"
				if err := os.Chmod(lockedPath, 0o444); err != nil {
					t.Fatal(err)
				}
				run = runCommand(t, directory, nil, encryptionArguments("--force")...)
				if err := os.Chmod(lockedPath, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			checkFailure(t, run, expectedMessage)
			previous.checkKept(t, directory)

			run = runCommand(t, directory, nil, encryptionArguments("--force")...)
			if run.exitCode != 0 {
				t.Fatalf("%s %s, once unlocked: %s", lockedName, lock, run.stderr)
			}
			if files := listFiles(t, directory); !slices.Equal(files, previous.files) {
				t.Fatalf("files %v", files)
			}
		}
	}
}

// Directories at the first .tmp-NNN names of both outputs, and at the first .old-NNN name of the payload file, are
// names in use on every system: the next numbers are taken, and the directories are left as they are, empty (CLI
// specification section 3.6, step 1; GO-PAR-1, the exclusive creation over a directory failing on Windows with "is a
// directory").
func TestForcedRunSkipsDirectoriesAtSiblingNames(t *testing.T) {
	const cborCryptainerName, cborPayloadName = "out.crypt.cbor", "out.crypt.cbor.payload"
	directory := prepareDirectory(t)
	if run := runCommand(t, directory, nil, encryptionArguments("--format", "cbor")...); run.exitCode != 0 {
		t.Fatalf("first run: %d %s", run.exitCode, run.stderr)
	}
	previousCryptainer := readFile(t, filepath.Join(directory, cborCryptainerName))
	directoryNames := []string{cborCryptainerName + ".tmp-000", cborPayloadName + ".old-000",
		cborPayloadName + ".tmp-000"}
	for _, name := range directoryNames {
		if err := os.Mkdir(filepath.Join(directory, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := runCommand(t, directory, nil, encryptionArguments("--format", "cbor", "--force")...)
	if run.exitCode != 0 || run.stdout != cborCryptainerName+"\n"+cborPayloadName+"\n" || run.stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if bytes.Equal(readFile(t, filepath.Join(directory, cborCryptainerName)), previousCryptainer) {
		t.Fatal("the cryptainer was not replaced")
	}
	for _, name := range directoryNames {
		if entries, err := os.ReadDir(filepath.Join(directory, name)); err != nil || len(entries) != 0 {
			t.Fatalf("%s changed: %v, %v", name, entries, err)
		}
	}
	expectedFiles := append([]string{"input.bin", cborCryptainerName, cborPayloadName, "profile.cbor"},
		directoryNames...)
	slices.Sort(expectedFiles)
	if files := listFiles(t, directory); !slices.Equal(files, expectedFiles) { // No .tmp-001 or .old-001 left
		t.Fatalf("files %v", files)
	}
}

// prepareLinkToReadOnlyFile creates in directory a read-only file holding "previous", and a symbolic link to it at
// linkName, or skips the test when links cannot be created; it returns the path of the target.
func prepareLinkToReadOnlyFile(t *testing.T, directory, linkName string) string {
	t.Helper()
	targetPath := filepath.Join(directory, "read-only target")
	writeFile(t, targetPath, []byte("previous"))
	if err := os.Chmod(targetPath, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(targetPath, 0o644) })
	if err := os.Symlink(targetPath, filepath.Join(directory, linkName)); err != nil {
		t.Skipf("symbolic links cannot be created: %v", err)
	}
	return targetPath
}

// checkReadOnlyTargetKept fails the test unless the target of prepareLinkToReadOnlyFile is unchanged and read-only.
func checkReadOnlyTargetKept(t *testing.T, targetPath string) {
	t.Helper()
	if string(readFile(t, targetPath)) != "previous" {
		t.Error("the target of the link changed")
	}
	if information, err := os.Lstat(targetPath); err != nil || information.Mode().Perm()&0o200 != 0 {
		t.Errorf("the target of the link is no longer read-only: %v", err)
	}
}

// On Windows, a symbolic link at the cryptainer path to a read-only file is replaced with --force, its target being
// left as it is: the read-only test reads the attributes of the link itself, as the C tool does (CLI specification
// section 3.6, step 2; GO-PAR-2).
func TestForcedRunReplacesALinkToAReadOnlyFileOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("no read-only files on POSIX systems")
	}
	const cborCryptainerName = "out.crypt.cbor"
	directory := prepareDirectory(t)
	targetPath := prepareLinkToReadOnlyFile(t, directory, cborCryptainerName)
	run := runCommand(t, directory, nil, encryptionArguments("--format", "cbor", "--bundle", "--force")...)
	if run.exitCode != 0 || run.stdout != cborCryptainerName+"\n" || run.stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	cryptainerPath := filepath.Join(directory, cborCryptainerName)
	if information, err := os.Lstat(cryptainerPath); err != nil || !information.Mode().IsRegular() {
		t.Fatalf("not a regular file: %v", err)
	}
	if len(readFile(t, cryptainerPath)) <= len("previous") {
		t.Fatal("no new cryptainer")
	}
	checkReadOnlyTargetKept(t, targetPath)
	if files := listFiles(t, directory); !slices.Equal(files, []string{"input.bin", cborCryptainerName,
		"profile.cbor", "read-only target"}) {
		t.Fatalf("files %v", files)
	}
}

// With -o clip.flightbox and a cryptainer format, the .flightbox suffix is stripped like the cryptainer suffixes
// (CLI specification section 3.3; GO-PAR-3).
func TestFlightboxSuffixIsStrippedForTheCryptainerFormats(t *testing.T) {
	directory := prepareDirectory(t)
	run := runCommand(t, directory, nil, "input.bin", "-p", "profile.cbor", "-o", "clip.flightbox", "--format",
		"cbor")
	if run.exitCode != 0 || run.stdout != "clip.crypt.cbor\nclip.crypt.cbor.payload\n" || run.stderr != "" {
		t.Fatalf("exit code %d, stdout %q, stderr %q", run.exitCode, run.stdout, run.stderr)
	}
	if files := listFiles(t, directory); !slices.Equal(files, []string{"clip.crypt.cbor", "clip.crypt.cbor.payload",
		"input.bin", "profile.cbor"}) {
		t.Fatalf("files %v", files)
	}
}
