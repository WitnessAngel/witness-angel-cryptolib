// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Command wa_flightbox_encrypt_file_cli encrypts a file into a cryptainer with a device profile, like
// "flightbox encrypt" does with a cryptoconf (encryptor specification, section 9), with the arguments, messages and
// exit statuses of the C tool of the same name. The payload ciphertext is offloaded into "<cryptainer file>.payload"
// unless --bundle is given; the payload file is created once the encryptor exists, written first, and the cryptainer
// last, so that a cryptainer never refers to a missing payload, and the files created are deleted on failure. Both
// are written to "<output>.tmp-NNN" files, flushed to their storage device and renamed to their final paths once
// complete (their directory being flushed too on POSIX systems), so that an interrupted run never leaves a partial
// file there (no signal handler is installed). Without --force, the renaming never replaces a file
// (hosttools.RenameWithoutReplacement), and an output appearing during the run is refused and kept. With --force,
// existing output files are only replaced once their new versions are complete, keeping their permission bits on
// POSIX systems; the previous payload file is moved aside first, and put back if the cryptainer cannot be
// replaced. With --bundle, a "<cryptainer file>.payload" left by a previous offloaded
// cryptainer is refused, or deleted with --force. Output files that are one of the input files are always refused.
//
// It goes through the public API of package flightbox, except for the decoding of the metadata file, which keeps
// the C tool's distinction between a document that is not WA-CBOR ("invalid metadata") and a WA-CBOR document
// that is not usable as metadata, such as an array ("cryptainer creation failed"). The encryption into the output
// files is that of flightbox.EncryptToFiles (hosttools.EncryptToOutputFiles), with output files of its own for
// --force and the messages of the C tool at each step.
//
// With --format flightbox, the output is a flightbox file (docs/specifications/flightbox_file_format.md), which the
// library writes as it encrypts, into "<flightbox file>~": created by the first write of the library, flushed to the
// storage device at each commit it asks for, and renamed to the flightbox file once finished (section 3 of
// docs/flightbox_specifications/flightbox_cli_specification.md). Without --force, the renaming never replaces a file
// (hosttools.RenameWithoutReplacement); with --force, it replaces the flightbox file, after a leftover temporary file
// was deleted at the first write, unless it is read-only (Windows).
package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
)

const (
	defaultChunkSize = 1024 * 1024
	maximumChunkSize = 1024 * 1024 * 1024
	exitFailure      = 1
	exitUsageError   = 2
)

type cliArguments struct {
	inputPath, profilePath string
	metadataPath           string
	hasMetadataPath        bool
	// "": the input path
	outputBasename    string
	hasOutputBasename bool
	// FormatCBOR for a flightbox file
	format flightbox.DocumentFormat
	// --format flightbox
	isFlightboxFile bool
	isBundle        bool
	isForced        bool
	chunkSize       int
}

type parsingOutcome int

const (
	parsedArguments parsingOutcome = iota
	helpRequested
	usageErrorFound
)

func usage() string {
	return fmt.Sprintf(`Usage: wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE

Encrypt INPUT_FILE (or '-' for stdin) into a cryptainer, with a WA-CBOR device profile.

Options:
  -p, --profile FILE          device profile (WA-CBOR), required
  -o, --output-basename NAME  basename of the output files (default: INPUT_FILE); a trailing
                              .crypt, .crypt.json, .crypt.cbor or .flightbox suffix, in any case, is
                              stripped
  -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)
  --format json|cbor|flightbox
                              cryptainer format, also used for its key ciphertexts (default: %s);
                              flightbox writes a single <basename>.flightbox file, in WA-CBOR, through
                              <basename>.flightbox~, which must not exist either
  --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded
                              into <cryptainer file>.payload, which must not exist with --bundle); no
                              effect with --format flightbox
  --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: %d)
  --force                     replace existing output files, once the new ones are complete (with
                              --bundle, delete an existing <cryptainer file>.payload)
  -h, --help                  show this help

Formats of this build: %s
`, hosttools.DocumentFormatNames[0], defaultChunkSize, strings.Join(append(slices.Clone(hosttools.DocumentFormatNames),
		"flightbox"), " "))
}

func printError(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", arguments...)
}

// The file operations of the commit of the outputs, which the tests replace to make them fail
var (
	replaceFile         = hosttools.ReplaceFile
	moveFileAside       = hosttools.MoveFileAside
	removeFile          = hosttools.RemoveFile
	syncDirectoryOfFile = hosttools.SyncDirectoryOfFile
	// The renaming of an output without --force
	renameWithoutReplacement = hosttools.RenameWithoutReplacement
)

// parseChunkSize accepts digits only, from 1 to 1 GiB.
func parseChunkSize(value string) (int, bool) {
	chunkSize, ok := hosttools.ParseUnsigned(value)
	if !ok || chunkSize < 1 || chunkSize > maximumChunkSize {
		return 0, false
	}
	return int(chunkSize), true
}

func parseCommandLine(commandLine []string) (*cliArguments, parsingOutcome) {
	arguments := &cliArguments{format: flightbox.FormatExtendedJSON, chunkSize: defaultChunkSize}
	hasInputPath, hasProfilePath := false, false
	for index := 0; index < len(commandLine); index++ {
		argument := commandLine[index]
		switch argument {
		case "-h", "--help":
			return nil, helpRequested
		case "--bundle":
			arguments.isBundle = true
		case "--force":
			arguments.isForced = true
		case "-p", "--profile", "-o", "--output-basename", "-m", "--metadata", "--format", "--chunk-size":
			if index+1 == len(commandLine) {
				printError("option %s needs a value", argument)
				return nil, usageErrorFound
			}
			index++
			value := commandLine[index]
			switch argument {
			case "-p", "--profile":
				arguments.profilePath, hasProfilePath = value, true
			case "-o", "--output-basename":
				arguments.outputBasename, arguments.hasOutputBasename = value, true
			case "-m", "--metadata":
				arguments.metadataPath, arguments.hasMetadataPath = value, true
			case "--format":
				if strings.EqualFold(value, "flightbox") {
					arguments.format, arguments.isFlightboxFile = flightbox.FormatCBOR, true
					break
				}
				format, ok := hosttools.ParseDocumentFormat(value)
				if !ok {
					printError("unknown format %s (json, cbor or flightbox)", value)
					return nil, usageErrorFound
				}
				arguments.format, arguments.isFlightboxFile = format, false
			default:
				chunkSize, ok := parseChunkSize(value)
				if !ok {
					printError("invalid chunk size %s", value)
					return nil, usageErrorFound
				}
				arguments.chunkSize = chunkSize
			}
		default:
			switch {
			case len(argument) > 1 && argument[0] == '-':
				printError("unknown option %s", argument)
				return nil, usageErrorFound
			case !hasInputPath:
				arguments.inputPath, hasInputPath = argument, true
			default:
				printError("unexpected argument %s", argument)
				return nil, usageErrorFound
			}
		}
	}
	if !hasInputPath || !hasProfilePath {
		printError("an input file and a profile (-p) are required")
		return nil, usageErrorFound
	}
	stdinUseCount := 0
	for _, path := range []string{arguments.inputPath, arguments.profilePath} {
		if path == "-" {
			stdinUseCount++
		}
	}
	if arguments.hasMetadataPath && arguments.metadataPath == "-" {
		stdinUseCount++
	}
	if stdinUseCount > 1 {
		printError("stdin ('-') can only be one of the input file, the profile and the metadata")
		return nil, usageErrorFound
	}
	if arguments.inputPath == "-" && !arguments.hasOutputBasename {
		printError("an output basename (-o) is required when the input is stdin")
		return nil, usageErrorFound
	}
	return arguments, parsedArguments
}

func printStatusError(context string, err error, withLocation bool) {
	kind := flightbox.ErrInternalError
	location := ""
	var libraryError *flightbox.Error
	if errors.As(err, &libraryError) {
		kind, location = libraryError.Kind, libraryError.Location
	} else {
		_ = errors.As(err, &kind)
	}
	message := fmt.Sprintf("Error: %s: %s [%s]", context, kind.Error(), kind.StatusName())
	if withLocation && location != "" {
		message += " at " + location
	}
	fmt.Fprintln(os.Stderr, message)
}

// cliOutput is an output file, written to a new temporary file next to its final path ("<final path>.tmp-NNN"),
// renamed to it only once complete: without --force, never replacing a file; with --force, replacing the existing
// file, which a failure never loses.
type cliOutput struct {
	finalPath string
	// Until renamed to the final path
	temporaryPath string
	sink          *hosttools.FileSink
	// The file at the write path was created by this run, and is deleted on failure
	isCreated bool
}

func (output *cliOutput) writePath() string {
	if output.temporaryPath != "" {
		return output.temporaryPath
	}
	return output.finalPath
}

func (output *cliOutput) open(isForced bool) bool {
	file, temporaryPath, ok := hosttools.OpenTemporaryOutputFile(output.finalPath, isForced)
	if !ok {
		printError("cannot create %s (temporary file)", output.finalPath)
		fmt.Fprintf(os.Stderr, "  the %s.tmp-NNN files left by interrupted runs can be deleted\n", output.finalPath)
		return false
	}
	output.temporaryPath = temporaryPath
	output.sink = hosttools.NewFileSink(file)
	output.isCreated = true
	return true
}

// Write writes to the open output.
func (output *cliOutput) Write(p []byte) (int, error) {
	return output.sink.Write(p)
}

// Close closes a complete output, once flushed down to its storage device: it is only renamed, or reported as
// written, when it would survive a power loss; an error if it is not known to be whole there.
func (output *cliOutput) Close() error {
	sink := output.sink
	output.sink = nil
	if sink == nil {
		return nil
	}
	return sink.Close()
}

// moveToFinalPath moves the temporary file of a complete output to its final path, which becomes its write path:
// with --force, replacing what is there; without it, never replacing a file (CLI specification, section 3.6, step 4).
func (output *cliOutput) moveToFinalPath(isForced bool) bool {
	if isForced {
		if replaceFile(output.temporaryPath, output.finalPath) != nil {
			printError("cannot replace %s", output.finalPath)
			return false
		}
	} else if err := renameWithoutReplacement(output.temporaryPath, output.finalPath); err != nil {
		if errors.Is(err, fs.ErrExist) {
			printError("%s already exists (use --force to overwrite it)", output.finalPath)
		} else {
			printError("cannot rename %s to %s", output.temporaryPath, output.finalPath)
		}
		return false
	}
	output.temporaryPath = ""
	return true
}

// commitOutputs keeps complete outputs, as wa_cli_commit_outputs() of the C tool does: their temporary files are
// renamed to the final paths, the payload file first and the cryptainer last, without replacing a file unless
// isForced. With --force, what is at payloadPath belongs to the cryptainer being replaced, even when the new one is
// bundled (payloadOutput is nil): it is moved aside first, put back if an output cannot be renamed, and deleted once
// both are. So a failure leaves the existing files as they were, never a cryptainer next to the payload of another
// one; without --force, a payload file renamed before its cryptainer could not be is deleted. If they cannot be put
// back, nothing is deleted, and the paths of the previous and new files are reported. A directory which cannot be
// synchronized afterwards is reported too, the outputs being kept.
func commitOutputs(isForced bool, cryptainerOutput, payloadOutput *cliOutput, payloadPath string) bool {
	payloadBackupPath := ""
	if isForced {
		// What a read-only attribute forbids (Windows) is refused before anything is moved
		for _, path := range []string{cryptainerOutput.finalPath, payloadPath} {
			if hosttools.FileIsReadOnly(path) {
				printError("cannot replace %s (read-only file)", path)
				return false
			}
		}
		if hosttools.FileExists(payloadPath) {
			backupPath, ok := moveFileAside(payloadPath)
			if !ok {
				printError("cannot replace %s", payloadPath)
				return false
			}
			payloadBackupPath = backupPath
		}
	}
	isPayloadMoved := payloadOutput != nil && payloadOutput.moveToFinalPath(isForced)
	if (payloadOutput != nil && !isPayloadMoved) || !cryptainerOutput.moveToFinalPath(isForced) {
		// Back to the existing files: the previous payload file, or none
		var isRestored bool
		if payloadBackupPath != "" {
			isRestored = replaceFile(payloadBackupPath, payloadPath) == nil
		} else {
			isRestored = !isPayloadMoved || removeFile(payloadPath) == nil
		}
		if isRestored && isPayloadMoved {
			payloadOutput.isCreated = false // The new payload file is replaced, or deleted
		} else if !isRestored {
			printError("cannot restore the previous state of %s; nothing was deleted:", payloadPath)
			if payloadBackupPath != "" {
				fmt.Fprintf(os.Stderr, "  the previous payload file is %s\n", payloadBackupPath)
			}
			if payloadOutput != nil {
				fmt.Fprintf(os.Stderr, "  the new payload file is %s\n", payloadOutput.writePath())
				payloadOutput.isCreated = false
			}
			fmt.Fprintf(os.Stderr, "  the new cryptainer file is %s\n", cryptainerOutput.writePath())
			cryptainerOutput.isCreated = false
		}
		return false
	}
	// The outputs are at their final paths, where they may have replaced existing files
	cryptainerOutput.isCreated = false
	if payloadOutput != nil {
		payloadOutput.isCreated = false
	}
	if payloadBackupPath != "" && removeFile(payloadBackupPath) != nil {
		fmt.Fprintf(os.Stderr, "Warning: cannot delete %s, the previous version of %s\n", payloadBackupPath,
			payloadPath)
	}
	// The files are synchronized already; their creation, renaming and deletion are with their directory
	if syncDirectoryOfFile(cryptainerOutput.finalPath) != nil {
		printError("cannot synchronize the directory of %s", cryptainerOutput.finalPath)
		return false
	}
	return true
}

// discard closes the output, and deletes it if created by this run and not committed.
func (output *cliOutput) discard() {
	if output.sink != nil {
		output.sink.Abandon()
		output.sink = nil
	}
	if output.isCreated {
		_ = os.Remove(output.writePath())
		output.isCreated = false
	}
	output.temporaryPath = ""
}

// errOutputNotCreated is the error of an output file that cannot be created, already reported.
var errOutputNotCreated = errors.New("output file not created")

// createOutput is the creation of an output file given to the encryption.
func createOutput(output *cliOutput, isForced bool) func() (hosttools.OutputFile, error) {
	return func() (hosttools.OutputFile, error) {
		if !output.open(isForced) {
			return nil, errOutputNotCreated
		}
		return output, nil
	}
}

// encrypt runs the encryption proper: the payload file first and the cryptainer last (also renamed in that order
// with --force), so that a new cryptainer never refers to a missing payload. payloadPath is where the payload file
// of this cryptainer file goes, or would go if it were not bundled. It reports whether it succeeded.
func encrypt(arguments *cliArguments, profile *flightbox.DeviceProfile, metadata any,
	cryptainerOutput, payloadOutput *cliOutput, payloadPath string) bool {
	input := io.Reader(os.Stdin)
	if arguments.inputPath != "-" {
		file, err := os.Open(arguments.inputPath)
		if err != nil {
			printError("cannot open the input file %s", arguments.inputPath)
			return false
		}
		defer file.Close()
		input = file
	}
	options := flightbox.EncryptorOptions{DocumentFormat: arguments.format}
	// The payload file is created once the encryptor exists, so that a profile or metadata refused at creation
	// leaves no file behind
	encryption := hosttools.OutputFileEncryption[*flightbox.Encryptor, *flightbox.FinishedCryptainer]{
		Source:      input,
		ReadBuffer:  make([]byte, arguments.chunkSize),
		IsOffloaded: payloadOutput != nil,
		NewEncryptor: func(payloadWriter io.Writer) (*flightbox.Encryptor, error) {
			if payloadWriter == nil {
				return flightbox.NewInlineEncryptor(profile, metadata, options)
			}
			return flightbox.NewOffloadedEncryptor(profile, metadata, payloadWriter, options)
		},
		CreateCryptainerFile: createOutput(cryptainerOutput, arguments.isForced),
	}
	if payloadOutput != nil {
		encryption.CreatePayloadFile = createOutput(payloadOutput, arguments.isForced)
	}
	step, err := hosttools.EncryptToOutputFiles(encryption)
	switch step {
	case hosttools.NoFailedStep:
	case hosttools.StepEncryptorCreation:
		printStatusError("cryptainer creation failed", err, false)
	case hosttools.StepSourceReading:
		printError("cannot read the input file %s", arguments.inputPath)
	case hosttools.StepPayloadEncryption:
		printStatusError("payload encryption failed", err, false)
	case hosttools.StepFinalization:
		printStatusError("finalization failed", err, false)
	case hosttools.StepPayloadFileClosing:
		printError("cannot write %s", payloadOutput.writePath())
	case hosttools.StepCryptainerFileWriting:
		printStatusError("cryptainer writing failed", err, false)
	default: // The creation of an output file, reported by cliOutput.open
	}
	if step != hosttools.NoFailedStep {
		return false
	}
	if !commitOutputs(arguments.isForced, cryptainerOutput, payloadOutput, payloadPath) {
		return false
	}
	fmt.Println(cryptainerOutput.finalPath)
	if payloadOutput != nil {
		fmt.Println(payloadOutput.finalPath)
	}
	return true
}

// checkOutputIsNotAnInput refuses an output path that is one of the input files: with --force, that input would be
// replaced (and the input file read while being replaced). Only an existing output can be such a file.
func checkOutputIsNotAnInput(arguments *cliArguments, outputPath string) bool {
	inputs := []struct {
		name, path string
		isGiven    bool
	}{
		{"input file", arguments.inputPath, true},
		{"profile", arguments.profilePath, true},
		{"metadata file", arguments.metadataPath, arguments.hasMetadataPath},
	}
	for _, input := range inputs {
		if input.isGiven && input.path != "-" && hosttools.FilesAreSame(outputPath, input.path) {
			printError("the output file %s is the %s", outputPath, input.name)
			return false
		}
	}
	return true
}

// checkOutputs refuses output paths that are input files, then, without --force, existing ones (as isTaken tells),
// in the order given.
func checkOutputs(arguments *cliArguments, paths []string, isTaken func(path string) bool) bool {
	for _, path := range paths {
		if !checkOutputIsNotAnInput(arguments, path) {
			return false
		}
	}
	if !arguments.isForced {
		for _, path := range paths {
			if isTaken(path) {
				printError("%s already exists (use --force to overwrite it)", path)
				return false
			}
		}
	}
	return true
}

// loadProfileAndMetadata reads and loads the profile, then reads and decodes the metadata file if any.
func loadProfileAndMetadata(arguments *cliArguments) (*flightbox.DeviceProfile, any, bool) {
	limits := flightbox.DefaultEncryptorLimits()
	profileBytes, err := hosttools.ReadFile(arguments.profilePath)
	if err != nil {
		printError("cannot read the profile %s", arguments.profilePath)
		return nil, nil, false
	}
	profile, err := flightbox.LoadDeviceProfile(profileBytes, limits)
	if err != nil {
		printStatusError("invalid device profile", err, true)
		return nil, nil, false
	}
	var metadata any
	if arguments.hasMetadataPath {
		metadataBytes, err := hosttools.ReadFile(arguments.metadataPath)
		if err != nil {
			printError("cannot read the metadata %s", arguments.metadataPath)
			return nil, nil, false
		}
		tree, err := encoding.DecodeWACBORSubprofileDocument(metadataBytes, limits.MaxCBORNestingDepth())
		if err != nil {
			printStatusError("invalid metadata", err, false)
			return nil, nil, false
		}
		metadata = encoding.ToNative(tree)
	}
	return profile, metadata, true
}

// run does everything after the parsing of the command line, and reports whether it succeeded.
func run(arguments *cliArguments, cryptainerOutput, payloadOutput *cliOutput, payloadPath string) bool {
	// Output names, refused early (nothing is generated then) when existing, or when one of the input files. With
	// --bundle, the payload file is the one a previous offloaded cryptainer of that name would have: left there, it
	// would pass for the payload of the new cryptainer, hence refused as well, and deleted with --force.
	if !checkOutputs(arguments, []string{cryptainerOutput.finalPath, payloadPath}, hosttools.FileExists) {
		return false
	}
	profile, metadata, ok := loadProfileAndMetadata(arguments)
	if !ok {
		return false
	}
	return encrypt(arguments, profile, metadata, cryptainerOutput, payloadOutput, payloadPath)
}

// pathIsTaken reports whether something is at path, a dangling symbolic link included.
func pathIsTaken(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// errReadOnlyTemporaryFile is the error of a read-only leftover temporary flightbox file, already reported.
var errReadOnlyTemporaryFile = errors.New("read-only leftover temporary file")

// newFlightboxFileOutput returns the output of the temporary file of a flightbox file, created at the first write
// of the library, exclusively: with --force, a leftover temporary file is deleted first (a symbolic link itself,
// not its target), unless it is read-only (Windows: section 3.6, step 3), which is reported and kept, and the new
// one gets the permission bits of the regular file it will replace (POSIX systems). isRefused tells whether that
// leftover was refused, the error being printed already.
func newFlightboxFileOutput(finalPath string, isForced bool) (output *hosttools.FlightboxFileOutput,
	isRefused func() bool) {
	isLeftoverRefused := false
	output = hosttools.NewFlightboxFileOutput(finalPath+flightbox.TemporaryFileSuffix,
		func(temporaryPath string) (*os.File, error) {
			if !isForced {
				return hosttools.OpenOutputFile(temporaryPath, false)
			}
			if pathIsTaken(temporaryPath) {
				if hosttools.FileIsReadOnly(temporaryPath) {
					printError("cannot replace %s (read-only file)", temporaryPath)
					isLeftoverRefused = true
					return nil, errReadOnlyTemporaryFile
				}
				if err := os.Remove(temporaryPath); err != nil {
					return nil, err
				}
			}
			return hosttools.CreateFlightboxTemporaryFile(temporaryPath, finalPath)
		})
	return output, func() bool { return isLeftoverRefused }
}

// renameFlightboxFile renames the closed temporary file to the flightbox file, replacing it only with --force;
// whether it succeeded, the error being reported.
func renameFlightboxFile(temporaryPath, finalPath string, isForced bool) bool {
	if !isForced {
		err := renameWithoutReplacement(temporaryPath, finalPath)
		switch {
		case err == nil:
			return true
		case errors.Is(err, fs.ErrExist):
			printError("%s already exists (use --force to overwrite it)", finalPath)
		default:
			printError("cannot rename %s to %s", temporaryPath, finalPath)
		}
		return false
	}
	// Section 3.6, step 3, for a replaced regular file
	if hosttools.FileIsReadOnly(finalPath) {
		printError("cannot replace %s (read-only file)", finalPath)
		return false
	}
	if replaceFile(temporaryPath, finalPath) != nil {
		printError("cannot replace %s", finalPath)
		return false
	}
	return true
}

// runFlightboxFile does everything after the parsing of the command line with --format flightbox, and reports
// whether it succeeded, and whether the temporary file was renamed; if not, it is the caller's to delete.
func runFlightboxFile(arguments *cliArguments, output *hosttools.FlightboxFileOutput, isOutputRefused func() bool,
	finalPath string) (isSuccessful, isRenamed bool) {
	if !checkOutputs(arguments, []string{finalPath, output.Path()}, pathIsTaken) {
		return false, false
	}
	profile, metadata, ok := loadProfileAndMetadata(arguments)
	if !ok {
		return false, false
	}
	input := io.Reader(os.Stdin)
	if arguments.inputPath != "-" {
		file, err := os.Open(arguments.inputPath)
		if err != nil {
			printError("cannot open the input file %s", arguments.inputPath)
			return false, false
		}
		defer file.Close()
		input = file
	}
	options := flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR}
	step, err := hosttools.EncryptToFlightboxFile(input, make([]byte, arguments.chunkSize),
		func(destination *hosttools.FlightboxFileOutput) (*flightbox.Encryptor, error) {
			return flightbox.NewFlightboxFileEncryptor(profile, metadata, destination, options)
		}, output)
	switch step {
	case hosttools.NoFailedStep:
	case hosttools.StepEncryptorCreation:
		if !isOutputRefused() {
			printStatusError("cryptainer creation failed", err, false)
		}
	case hosttools.StepSourceReading:
		printError("cannot read the input file %s", arguments.inputPath)
	case hosttools.StepPayloadEncryption:
		printStatusError("payload encryption failed", err, false)
	case hosttools.StepFinalization:
		printStatusError("finalization failed", err, false)
	default: // StepFlightboxFileClosing
		printError("cannot write %s", output.Path())
	}
	if step != hosttools.NoFailedStep || !renameFlightboxFile(output.Path(), finalPath, arguments.isForced) {
		return false, false
	}
	// The renaming is with the directory; the flightbox file is kept if it cannot be synchronized
	if syncDirectoryOfFile(finalPath) != nil {
		printError("cannot synchronize the directory of %s", finalPath)
		return false, true
	}
	fmt.Println(finalPath)
	return true, true
}

func main() {
	commandLine, ok := hosttools.CommandLineArguments()
	if !ok {
		printError("the arguments are not valid Unicode")
		fmt.Fprint(os.Stderr, usage())
		os.Exit(exitUsageError)
	}
	arguments, outcome := parseCommandLine(commandLine)
	switch outcome {
	case helpRequested:
		fmt.Print(usage())
		return
	case usageErrorFound:
		fmt.Fprint(os.Stderr, usage())
		os.Exit(exitUsageError)
	}
	basename := arguments.inputPath
	if arguments.hasOutputBasename {
		basename = arguments.outputBasename
	}
	// The name of the outputs in Unicode NFC, before the suffix handling; directories and inputs are used as given
	basename = hosttools.PathWithNFCName(basename)
	if arguments.isFlightboxFile {
		flightboxFilePath, ok := hosttools.BuildFlightboxFilePath(basename)
		if !ok {
			printError("invalid output basename")
			os.Exit(exitFailure)
		}
		output, isOutputRefused := newFlightboxFileOutput(flightboxFilePath, arguments.isForced)
		isSuccessful, isRenamed := runFlightboxFile(arguments, output, isOutputRefused, flightboxFilePath)
		// On failure, delete the temporary file if this run created it and did not rename it
		if !isSuccessful {
			output.Abandon()
			if output.IsCreated() && !isRenamed {
				_ = os.Remove(output.Path())
			}
			os.Exit(exitFailure)
		}
		return
	}
	cryptainerPath, ok := hosttools.BuildCryptainerPath(basename, arguments.format)
	if !ok {
		printError("invalid output basename")
		os.Exit(exitFailure)
	}
	payloadPath := hosttools.BuildPayloadPath(cryptainerPath)
	var payloadOutput *cliOutput
	if !arguments.isBundle {
		payloadOutput = &cliOutput{finalPath: payloadPath}
	}
	cryptainerOutput := &cliOutput{finalPath: cryptainerPath}

	isSuccessful := run(arguments, cryptainerOutput, payloadOutput, payloadPath)
	// On failure, delete what this run created and did not move to a final path, cryptainer first
	cryptainerOutput.discard()
	if payloadOutput != nil {
		payloadOutput.discard()
	}
	if !isSuccessful {
		os.Exit(exitFailure)
	}
}
