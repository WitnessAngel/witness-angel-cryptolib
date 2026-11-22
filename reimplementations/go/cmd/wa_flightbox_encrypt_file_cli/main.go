// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// Command wa_flightbox_encrypt_file_cli encrypts a file into a cryptainer with a device profile, like
// "flightbox encrypt" does with a cryptoconf (encryptor specification, section 9), with the arguments, messages and
// exit statuses of the C tool of the same name. The payload ciphertext is offloaded into "<cryptainer file>.payload"
// unless --bundle is given; the payload file is written first and the cryptainer last, so that a cryptainer never
// refers to a missing payload, and the files created are deleted on failure. With --force, existing output files
// are only replaced (by renaming) once their new versions are complete; output files that are one of the input
// files are always refused.
//
// It goes through the public API of package flightbox, except for the decoding of the metadata file, which keeps
// the C tool's distinction between a document that is not WA-CBOR ("invalid metadata") and a WA-CBOR document
// that is not usable as metadata, such as an array ("cryptainer creation failed").
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/internal/hosttools"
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
	format            flightbox.DocumentFormat
	isBundle          bool
	isForced          bool
	chunkSize         int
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
                              .crypt, .crypt.json or .crypt.cbor suffix, in any case, is stripped
  -m, --metadata FILE         cryptainer metadata, a WA-CBOR map (default: none)
  --format json|cbor          cryptainer format, also used for its key ciphertexts (default: %s)
  --bundle                    embed the payload ciphertext in the cryptainer (default: offloaded
                              into <cryptainer file>.payload)
  --chunk-size N              bytes read from the input at a time, at most 1 GiB (default: %d)
  --force                     replace existing output files, once the new ones are complete
  -h, --help                  show this help

Formats of this build: %s
`, hosttools.DocumentFormatNames[0], defaultChunkSize, strings.Join(hosttools.DocumentFormatNames, " "))
}

func printError(format string, arguments ...any) {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", arguments...)
}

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
				format, ok := hosttools.ParseDocumentFormat(value)
				if !ok {
					printError("unknown format %s (json or cbor)", value)
					return nil, usageErrorFound
				}
				arguments.format = format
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

// cliOutput is an output file. Without --force it is created exclusively at its final path; with --force it is
// written to a new temporary file next to it, renamed over the final path only once complete, so that a failure
// never loses the existing file.
type cliOutput struct {
	finalPath string
	// With --force only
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
	var file *os.File
	reason := " (existing file?)"
	if isForced {
		reason = " (temporary file)"
		if temporaryFile, temporaryPath, ok := hosttools.OpenTemporaryOutputFile(output.finalPath); ok {
			file, output.temporaryPath = temporaryFile, temporaryPath
		}
	} else if createdFile, err := hosttools.OpenOutputFile(output.finalPath, false); err == nil {
		file = createdFile
	}
	if file == nil {
		printError("cannot create %s%s", output.finalPath, reason)
		return false
	}
	output.sink = hosttools.NewFileSink(file)
	output.isCreated = true
	return true
}

func (output *cliOutput) close() bool {
	sink := output.sink
	output.sink = nil
	return sink == nil || sink.Close() == nil
}

// commit keeps a complete output: its temporary file is moved to its final path (already there without --force).
func (output *cliOutput) commit() bool {
	if output.temporaryPath != "" {
		if hosttools.ReplaceFile(output.temporaryPath, output.finalPath) != nil {
			printError("cannot replace %s", output.finalPath)
			return false
		}
		output.temporaryPath = ""
	}
	// Now at its final path, where it may have replaced an existing file
	output.isCreated = false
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

// readChunk fills buffer from the input, short only at its end.
func readChunk(input io.Reader, buffer []byte) (int, error) {
	length, err := io.ReadFull(input, buffer)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return length, err
}

// encryptPayload runs step 2 over the whole input, and its end; nil after an error, already reported.
func encryptPayload(encryptor *flightbox.Encryptor, input io.Reader, chunk []byte,
	inputPath string) *flightbox.FinishedCryptainer {
	defer encryptor.Close()
	for {
		readCount, err := readChunk(input, chunk)
		if err != nil {
			printError("cannot read the input file %s", inputPath)
			return nil
		}
		if readCount > 0 {
			if _, err := encryptor.Write(chunk[:readCount]); err != nil {
				printStatusError("payload encryption failed", err, false)
				return nil
			}
		}
		if readCount < len(chunk) {
			break
		}
	}
	finished, err := encryptor.Finalize()
	if err != nil {
		printStatusError("finalization failed", err, false)
		return nil
	}
	return finished
}

// encrypt runs the encryption proper: the payload file first and the cryptainer last (also renamed in that order
// with --force), so that a new cryptainer never refers to a missing payload. It reports whether it succeeded.
func encrypt(arguments *cliArguments, profile *flightbox.DeviceProfile, metadata any,
	cryptainerOutput, payloadOutput *cliOutput) bool {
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
	chunk := make([]byte, arguments.chunkSize)

	options := flightbox.EncryptorOptions{Format: arguments.format, Metadata: metadata}
	if payloadOutput != nil {
		if !payloadOutput.open(arguments.isForced) {
			return false
		}
		options.PayloadSink = payloadOutput.sink
	}
	encryptor, err := flightbox.NewEncryptor(profile, options)
	if err != nil {
		printStatusError("cryptainer creation failed", err, false)
		return false
	}
	finished := encryptPayload(encryptor, input, chunk, arguments.inputPath)
	if finished == nil {
		return false
	}
	if payloadOutput != nil && !payloadOutput.close() {
		printError("cannot write %s", payloadOutput.writePath())
		return false
	}

	if !cryptainerOutput.open(arguments.isForced) {
		return false
	}
	_, err = finished.WriteTo(cryptainerOutput.sink)
	if !cryptainerOutput.close() && err == nil {
		err = flightbox.ErrSinkWriteFailure
	}
	if err != nil {
		printStatusError("cryptainer writing failed", err, false)
		return false
	}
	if payloadOutput != nil && !payloadOutput.commit() {
		return false
	}
	if !cryptainerOutput.commit() {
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

// run does everything after the parsing of the command line, and reports whether it succeeded.
func run(arguments *cliArguments, cryptainerOutput, payloadOutput *cliOutput) bool {
	limits := flightbox.DefaultLimits()

	// Output names, refused early (nothing is generated then) when existing, or when one of the input files
	outputs := []*cliOutput{cryptainerOutput}
	if payloadOutput != nil {
		outputs = append(outputs, payloadOutput)
	}
	for _, output := range outputs {
		if !checkOutputIsNotAnInput(arguments, output.finalPath) {
			return false
		}
	}
	if !arguments.isForced {
		for _, output := range outputs {
			if hosttools.FileExists(output.finalPath) {
				printError("%s already exists (use --force to overwrite it)", output.finalPath)
				return false
			}
		}
	}

	// Profile and metadata
	profileBytes, err := hosttools.ReadFile(arguments.profilePath)
	if err != nil {
		printError("cannot read the profile %s", arguments.profilePath)
		return false
	}
	profile, err := flightbox.LoadDeviceProfile(profileBytes, limits)
	if err != nil {
		printStatusError("invalid device profile", err, true)
		return false
	}
	var metadata any
	if arguments.hasMetadataPath {
		metadataBytes, err := hosttools.ReadFile(arguments.metadataPath)
		if err != nil {
			printError("cannot read the metadata %s", arguments.metadataPath)
			return false
		}
		tree, err := encoding.DecodeWACBORSubprofileDocument(metadataBytes, limits.MaxCBORNestingDepth())
		if err != nil {
			printStatusError("invalid metadata", err, false)
			return false
		}
		metadata = encoding.ToNative(tree)
	}
	return encrypt(arguments, profile, metadata, cryptainerOutput, payloadOutput)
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
	cryptainerPath, ok := hosttools.BuildCryptainerPath(basename, arguments.format)
	if !ok {
		printError("invalid output basename")
		os.Exit(exitFailure)
	}
	var payloadOutput *cliOutput
	if !arguments.isBundle {
		payloadOutput = &cliOutput{finalPath: hosttools.BuildPayloadPath(cryptainerPath)}
	}
	cryptainerOutput := &cliOutput{finalPath: cryptainerPath}

	isSuccessful := run(arguments, cryptainerOutput, payloadOutput)
	// On failure, delete what this run created and did not move to a final path, cryptainer first
	cryptainerOutput.discard()
	if payloadOutput != nil {
		payloadOutput.discard()
	}
	if !isSuccessful {
		os.Exit(exitFailure)
	}
}
