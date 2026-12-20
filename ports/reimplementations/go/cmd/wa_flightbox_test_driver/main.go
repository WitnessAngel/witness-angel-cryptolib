// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

// The driver encrypts with a predictable generator by default, so it is left out of builds and installs unless the
// wa_test_driver tag is given: go build -tags wa_test_driver ./cmd/...

//go:build wa_test_driver

// Command wa_flightbox_test_driver exposes the primitives, the codecs, profile loading and deterministic cryptainer
// creation to the interoperability suite (ports/reimplementations/c-language/tests/interop), with the protocol of the C
// test driver of the same name: each subcommand runs one library function on hex arguments (or @FILE for the raw
// bytes of a file, beyond command line limits) and prints one JSON object on stdout, with byte strings in lowercase
// hex, and "status" holding the status name. Trees are printed as their serialization by both writers ("json" and
// "cbor"). Exit code: 0 when the subcommand ran (whatever its status), 2 on usage errors, 1 on driver failures.
//
// Subcommands:
//
//	build-info                                                implementation, version, crypto backend, formats
//	symmetric-encrypt ALGO KEY IV_OR_NONCE PLAINTEXT          one-shot cipherdict of a given symkey
//	hpke-seal x25519|ml-kem-768 PK RANDOMNESS INFO AAD PLAINTEXT
//	                                                          HPKE base mode seal, the KEM drawing RANDOMNESS
//	ml-kem-encapsulate PK COINS                               ML-KEM-768 derandomized encapsulation
//	cbor-decode CBOR                                          decode a WA-CBOR document, print it back
//	serialize FORMAT symkey ALGO KEY IV_OR_NONCE              intermediate structures, serialized with S_F
//	serialize FORMAT shard WRITTEN_INDEX SHARD                (WRITTEN_INDEX is the 1-based index of the shard)
//	serialize FORMAT key-struct KEY_BYTES [METADATA_CBOR]
//	wrap-key FORMAT ALGO PUBLIC_KEY KEY_BYTES [METADATA_CBOR] key struct wrap with system randomness; PUBLIC_KEY
//	                                                          is MODULUS:EXPONENT for RSA_OAEP
//	load-profile PROFILE_FILE                                 profile loading status and error location
//	encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE [--output-payload FILE]
//	                   [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
//	                                                          deterministic cryptainer (seeded random, clock T in
//	                                                          1/10000 s incremented per call); offloaded when
//	                                                          --output-payload is given; N = 0 for one chunk
//	encrypt-cryptainer --profile FILE --input FILE --output-flightbox FILE
//	                   [--format cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
//	                                                          the same, into a flightbox file written directly,
//	                                                          without a temporary name nor commits
//
// build-info prints flightbox.GetBuildInformation(): "implementation": "go", "version", "backend": "GO_CRYPTO",
// "document_formats" and "test_support", the fields common to every implementation, then "fips140_enabled",
// "fips140_version" and "go_version". Like the Rust driver, encrypt-cryptainer does not report the
// allocator figures of the C driver, which Go cannot measure per allocation.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/core"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/hosttools"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

const (
	statusOK          = "WA_STATUS_OK"
	exitFailure       = 1
	exitUsageError    = 2
	defaultSeed       = 1
	maximumShardIndex = 255
)

// driverError is how a subcommand ended when it did not print its JSON object.
type driverError int

const (
	// usageFailure: exit code 2, after the usage
	usageFailure driverError = iota + 1
	// driverFailure: exit code 1
	driverFailure
)

func (failure driverError) Error() string {
	if failure == usageFailure {
		return "usage error"
	}
	return "driver failure"
}

func usageError(format string, arguments ...any) error {
	fmt.Fprintf(os.Stderr, "Error: "+format+"\n", arguments...)
	return usageFailure
}

/* JSON OUTPUT */

// jsonOutput is the JSON object printed by a subcommand, with the separators of Python's json.dumps().
type jsonOutput struct {
	text strings.Builder
}

func writeJSONString(output *strings.Builder, text string) {
	output.WriteByte('"')
	for _, character := range text {
		switch {
		case character == '"' || character == '\\':
			output.WriteByte('\\')
			output.WriteRune(character)
		case character < 0x20:
			fmt.Fprintf(output, "\\u%04x", character)
		default:
			output.WriteRune(character)
		}
	}
	output.WriteByte('"')
}

func (output *jsonOutput) beginField(name string) {
	if output.text.Len() == 0 {
		output.text.WriteString("{")
	} else {
		output.text.WriteString(", ")
	}
	writeJSONString(&output.text, name)
	output.text.WriteString(": ")
}

func (output *jsonOutput) textField(name, text string) {
	output.beginField(name)
	writeJSONString(&output.text, text)
}

func (output *jsonOutput) integerField(name string, integer uint64) {
	output.beginField(name)
	output.text.WriteString(strconv.FormatUint(integer, 10))
}

func (output *jsonOutput) rawField(name, json string) {
	output.beginField(name)
	output.text.WriteString(json)
}

func (output *jsonOutput) hexField(name string, bytes []byte) {
	output.beginField(name)
	output.text.WriteByte('"')
	output.text.WriteString(hosttools.EncodeHex(bytes))
	output.text.WriteByte('"')
}

func (output *jsonOutput) statusField(err error) {
	output.textField("status", statusName(err))
}

// treeFields adds the fields "json" and "cbor": the tree serialized by each writer.
func (output *jsonOutput) treeFields(tree *encoding.Value) {
	for _, format := range []common.DocumentFormat{common.FormatExtendedJSON, common.FormatCBOR} {
		output.hexField(format.String(), encoding.SerializeToBytes(tree, format))
	}
}

func (output *jsonOutput) print() error {
	if output.text.Len() == 0 {
		output.text.WriteString("{}\n")
	} else {
		output.text.WriteString("}\n")
	}
	if _, err := os.Stdout.WriteString(output.text.String()); err != nil {
		return driverFailure
	}
	return nil
}

func statusName(err error) string {
	if err == nil {
		return statusOK
	}
	var libraryError *common.Error
	if errors.As(err, &libraryError) {
		return libraryError.Kind.StatusName()
	}
	var kind common.ErrorKind
	if errors.As(err, &kind) {
		return kind.StatusName()
	}
	return common.ErrInternalError.StatusName()
}

/* ARGUMENT HELPERS */

// decodeHexArgument returns bytes given in hex, or the content of a file for @FILE.
func decodeHexArgument(name, digits string) ([]byte, error) {
	if path, isFile := strings.CutPrefix(digits, "@"); isFile {
		content, err := hosttools.ReadFile(path)
		if err != nil {
			return nil, usageError("cannot read %s for %s", path, name)
		}
		return content, nil
	}
	decoded, ok := hosttools.DecodeHex(digits)
	if !ok {
		return nil, usageError("invalid hex for %s", name)
	}
	return decoded, nil
}

// parseSymkey returns the symkey of an algorithm, a key and an IV or nonce, of the sizes of section 3.3.
func parseSymkey(algoName, keyDigits, ivOrNonceDigits string) (*primitives.Symkey, error) {
	algo, ok := primitives.SymmetricCipherAlgoFromName(algoName)
	if !ok {
		return nil, usageError("unknown symmetric algo %s", algoName)
	}
	key, err := decodeHexArgument("KEY", keyDigits)
	if err != nil {
		return nil, err
	}
	ivOrNonce, err := decodeHexArgument("IV_OR_NONCE", ivOrNonceDigits)
	if err != nil {
		return nil, err
	}
	symkey, ok := primitives.SymkeyFromParts(algo, key, ivOrNonce)
	clear(key)
	if !ok {
		return nil, usageError("a %d-byte key and a %d-byte IV or nonce are expected", primitives.SymkeyKeySize,
			algo.IVOrNonceLength())
	}
	return symkey, nil
}

// decodeMetadata decodes optional WA-CBOR metadata ("" or a missing argument: none). It returns the metadata, the
// error of their decoding (a status), and a usage error.
func decodeMetadata(digits []string) (*encoding.Value, error, error) {
	if len(digits) == 0 || digits[0] == "" {
		return nil, nil, nil
	}
	cbor, err := decodeHexArgument("METADATA_CBOR", digits[0])
	if err != nil {
		return nil, nil, err
	}
	metadata, decodingError := encoding.DecodeWACBORSubprofileDocument(cbor,
		common.DefaultEncryptorLimits().MaxCBORNestingDepth())
	return metadata, decodingError, nil
}

func parseFormat(name string) (common.DocumentFormat, error) {
	format, ok := hosttools.ParseDocumentFormat(name)
	if !ok {
		return 0, usageError("unknown format %s (json or cbor)", name)
	}
	return format, nil
}

func parseUnsigned(name, text string) (uint64, error) {
	value, ok := hosttools.ParseUnsigned(text)
	if !ok {
		return 0, usageError("invalid %s %s", name, text)
	}
	return value, nil
}

/* SUBCOMMANDS */

func symmetricEncrypt(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 4 {
		return nil, usageFailure
	}
	symkey, err := parseSymkey(arguments[0], arguments[1], arguments[2])
	if err != nil {
		return nil, err
	}
	defer symkey.Wipe()
	plaintext, err := decodeHexArgument("PLAINTEXT", arguments[3])
	if err != nil {
		return nil, err
	}
	output := &jsonOutput{}
	cipherdict, err := primitives.SymmetricEncryptToCipherdict(symkey, plaintext)
	if err == nil {
		output.treeFields(cipherdict)
	}
	output.statusField(err)
	return output, nil
}

func parseHPKEKEM(name string) (primitives.HPKEKEM, bool) {
	switch name {
	case "x25519":
		return primitives.DHKEMX25519, true
	case "ml-kem-768":
		return primitives.MLKEM768, true
	}
	return 0, false
}

func hpkeSeal(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 6 {
		return nil, usageFailure
	}
	kem, ok := parseHPKEKEM(arguments[0])
	if !ok {
		return nil, usageError("unknown KEM %s (x25519 or ml-kem-768)", arguments[0])
	}
	var values [5][]byte
	for index, name := range []string{"PK", "RANDOMNESS", "INFO", "AAD", "PLAINTEXT"} {
		value, err := decodeHexArgument(name, arguments[1+index])
		if err != nil {
			return nil, err
		}
		values[index] = value
	}
	publicKey, randomness, info, aad, plaintext := values[0], values[1], values[2], values[3], values[4]
	if len(publicKey) != kem.PublicKeyLength() {
		return nil, usageError("a %d-byte public key is expected", kem.PublicKeyLength())
	}
	// The KEM draws its ephemeral randomness from the random hook: replay RANDOMNESS
	hooks := testsupport.NewReplayedRandomHooks(randomness)
	enc, sealed, err := primitives.HPKEBaseModeSeal(hooks, kem, publicKey, info, aad, plaintext)
	output := &jsonOutput{}
	if err == nil {
		output.hexField("enc", enc)
		output.hexField("sealed", sealed)
	}
	output.integerField("consumed_randomness_length", uint64(hooks.Offset))
	output.statusField(err)
	return output, nil
}

func mlKEMEncapsulate(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 2 {
		return nil, usageFailure
	}
	publicKey, err := decodeHexArgument("PK", arguments[0])
	if err != nil {
		return nil, err
	}
	coins, err := decodeHexArgument("COINS", arguments[1])
	if err != nil {
		return nil, err
	}
	if len(publicKey) != primitives.MLKEM768PublicKeySize || len(coins) != primitives.MLKEM768CoinsSize {
		return nil, usageError("a %d-byte public key and %d-byte coins are expected",
			primitives.MLKEM768PublicKeySize, primitives.MLKEM768CoinsSize)
	}
	// The modulus check of profile loading first, as the library does
	var kemCiphertext, sharedSecret []byte
	err = primitives.CheckMLKEM768PublicKey(publicKey)
	if err == nil {
		kemCiphertext, sharedSecret, err = primitives.MLKEM768EncapsulateDerandomized(publicKey, coins)
	}
	output := &jsonOutput{}
	if err == nil {
		output.hexField("kem_ciphertext", kemCiphertext)
		output.hexField("shared_secret", sharedSecret)
	}
	output.statusField(err)
	return output, nil
}

func cborDecode(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 1 {
		return nil, usageFailure
	}
	cbor, err := decodeHexArgument("CBOR", arguments[0])
	if err != nil {
		return nil, err
	}
	output := &jsonOutput{}
	tree, err := encoding.DecodeWACBORSubprofileDocument(cbor, common.DefaultEncryptorLimits().MaxCBORNestingDepth())
	if err == nil {
		output.treeFields(tree)
	}
	output.statusField(err)
	return output, nil
}

func serialize(arguments []string) (*jsonOutput, error) {
	if len(arguments) < 2 {
		return nil, usageFailure
	}
	format, err := parseFormat(arguments[0])
	if err != nil {
		return nil, err
	}
	structureName, values := arguments[1], arguments[2:]
	var serialized *encoding.SecretBuffer
	var status error
	switch {
	case structureName == "symkey" && len(values) == 3:
		symkey, err := parseSymkey(values[0], values[1], values[2])
		if err != nil {
			return nil, err
		}
		serialized = symkey.Serialize(format)
		symkey.Wipe()
	case structureName == "shard" && len(values) == 2:
		writtenIndex, err := parseUnsigned("WRITTEN_INDEX", values[0])
		if err != nil {
			return nil, err
		}
		if writtenIndex < 1 || writtenIndex > maximumShardIndex {
			return nil, usageFailure
		}
		shard, err := decodeHexArgument("SHARD", values[1])
		if err != nil {
			return nil, err
		}
		serialized = core.SerializeShard(format, int(writtenIndex)-1, shard)
	case structureName == "key-struct" && (len(values) == 1 || len(values) == 2):
		keyBytes, err := decodeHexArgument("KEY_BYTES", values[0])
		if err != nil {
			return nil, err
		}
		metadata, decodingError, err := decodeMetadata(values[1:])
		if err != nil {
			return nil, err
		}
		status = decodingError
		if status == nil {
			serialized, status = primitives.SerializeKeyStruct(format, keyBytes, metadata)
		}
	case structureName == "symkey" || structureName == "shard" || structureName == "key-struct":
		return nil, usageFailure
	default:
		return nil, usageError("unknown structure %s (symkey, shard or key-struct)", structureName)
	}
	output := &jsonOutput{}
	if status == nil {
		output.hexField("serialized", serialized.Bytes())
		serialized.Wipe()
	}
	output.statusField(status)
	return output, nil
}

// checkPublicKey applies the key constraints of profile loading.
func checkPublicKey(algo primitives.AsymmetricCipherAlgo, modulusOrKeyBytes, publicExponent []byte) error {
	switch algo {
	case primitives.RSAOAEP:
		return primitives.CheckRSAPublicKey(modulusOrKeyBytes, publicExponent,
			common.DefaultEncryptorLimits().MaxRSAModulusBits())
	case primitives.ECIESX25519:
		return primitives.CheckX25519PublicKey(modulusOrKeyBytes)
	}
	return primitives.CheckMLKEM768PublicKey(modulusOrKeyBytes)
}

func wrapKey(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 4 && len(arguments) != 5 {
		return nil, usageFailure
	}
	format, err := parseFormat(arguments[0])
	if err != nil {
		return nil, err
	}
	algoName, publicKeyText := arguments[1], arguments[2]
	algo, ok := primitives.AsymmetricCipherAlgoFromName(algoName)
	if !ok {
		return nil, usageError("unknown asymmetric algo %s", algoName)
	}
	var modulusOrKeyBytes, publicExponent []byte
	if algo == primitives.RSAOAEP {
		// Split at the last colon, the exponent being hex digits only: the modulus can be an @FILE with a drive letter
		separatorIndex := strings.LastIndex(publicKeyText, ":")
		if separatorIndex < 0 {
			return nil, usageError("an RSA_OAEP public key is given as MODULUS:EXPONENT")
		}
		modulusDigits, exponentDigits := publicKeyText[:separatorIndex], publicKeyText[separatorIndex+1:]
		if modulusOrKeyBytes, err = decodeHexArgument("MODULUS", modulusDigits); err != nil {
			return nil, err
		}
		if publicExponent, err = decodeHexArgument("EXPONENT", exponentDigits); err != nil {
			return nil, err
		}
	} else if modulusOrKeyBytes, err = decodeHexArgument("PUBLIC_KEY", publicKeyText); err != nil {
		return nil, err
	}
	keyBytes, err := decodeHexArgument("KEY_BYTES", arguments[3])
	if err != nil {
		return nil, err
	}
	metadata, status, err := decodeMetadata(arguments[4:])
	if err != nil {
		return nil, err
	}
	output := &jsonOutput{}
	// The key constraints of profile loading first, as the library does
	if status == nil {
		status = checkPublicKey(algo, modulusOrKeyBytes, publicExponent)
	}
	publicKey := &primitives.AsymmetricPublicKey{Algo: algo, KeyBytes: modulusOrKeyBytes}
	if status == nil && algo == primitives.RSAOAEP {
		publicKey.KeyBytes = nil
		publicKey.RSA, status = primitives.NewRSAPublicKey(modulusOrKeyBytes, publicExponent)
	}
	if status == nil {
		var cipherdict *encoding.Value
		cipherdict, status = primitives.AsymmetricWrapKeyStruct(common.SystemHooks{}, publicKey, format, keyBytes,
			metadata)
		if status == nil {
			output.treeFields(cipherdict)
		}
	}
	output.statusField(status)
	return output, nil
}

func loadProfile(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 1 {
		return nil, usageFailure
	}
	profileBytes, err := hosttools.ReadFile(arguments[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: cannot read %s\n", arguments[0])
		return nil, driverFailure
	}
	_, err = core.LoadDeviceProfile(profileBytes, common.DefaultEncryptorLimits())
	output := &jsonOutput{}
	output.statusField(err)
	output.textField("location", common.LocationOf(err))
	return output, nil
}

type encryptionArguments struct {
	profilePath, inputPath, cryptainerPath string
	payloadPath, metadataPath              string
	hasPayloadPath, hasMetadataPath        bool
	// --output-flightbox: the flightbox file, instead of the cryptainer and payload files
	flightboxPath    string
	hasFlightboxPath bool
	format           common.DocumentFormat
	// 0: one chunk
	chunkSize, seed, time uint64
}

func parseEncryptionArguments(arguments []string) (*encryptionArguments, error) {
	parsed := &encryptionArguments{format: common.FormatExtendedJSON, seed: defaultSeed,
		time: testsupport.DefaultTime}
	var hasProfilePath, hasInputPath, hasCryptainerPath, hasFormat bool
	var err error
	for index := 0; index+1 < len(arguments); index += 2 {
		name, value := arguments[index], arguments[index+1]
		switch name {
		case "--profile":
			parsed.profilePath, hasProfilePath = value, true
		case "--input":
			parsed.inputPath, hasInputPath = value, true
		case "--output-cryptainer":
			parsed.cryptainerPath, hasCryptainerPath = value, true
		case "--output-payload":
			parsed.payloadPath, parsed.hasPayloadPath = value, true
		case "--output-flightbox":
			parsed.flightboxPath, parsed.hasFlightboxPath = value, true
		case "--metadata":
			parsed.metadataPath, parsed.hasMetadataPath = value, true
		case "--format":
			parsed.format, err = parseFormat(value)
			hasFormat = true
		case "--chunk-size":
			parsed.chunkSize, err = parseUnsigned("chunk size", value)
		case "--seed":
			parsed.seed, err = parseUnsigned("seed", value)
		case "--time":
			parsed.time, err = parseUnsigned("time", value)
		default:
			err = usageError("unknown option %s", name)
		}
		if err != nil {
			return nil, err
		}
	}
	const requiredOptions = "--profile, --input, and --output-cryptainer or --output-flightbox are required, " +
		"options taking a value"
	if parsed.hasFlightboxPath {
		// The documents of a flightbox file are WA-CBOR (section 4.5 of the command-line specification)
		if hasCryptainerPath || parsed.hasPayloadPath {
			return nil, usageError("--output-flightbox excludes --output-cryptainer and --output-payload")
		}
		if hasFormat && parsed.format != common.FormatCBOR {
			return nil, usageError("--output-flightbox takes the cbor format only")
		}
		parsed.format = common.FormatCBOR
	} else if !hasCryptainerPath {
		return nil, usageError(requiredOptions)
	}
	if len(arguments)%2 != 0 || !hasProfilePath || !hasInputPath {
		return nil, usageError(requiredOptions)
	}
	return parsed, nil
}

// flightboxFileBuffer is the in-memory destination of a flightbox file, whose commits do nothing.
type flightboxFileBuffer struct {
	bytes.Buffer
}

func (*flightboxFileBuffer) Sync() error { return nil }

// encryptDeterministically returns the cryptainer and, when offloaded, the payload ciphertext, or the flightbox file
// as the cryptainer with --output-flightbox; the location of a profile loading error is returned too, those of other
// errors not being reported.
func encryptDeterministically(arguments *encryptionArguments, hooks common.PlatformHooks, profileBytes,
	metadataBytes, payload []byte) (cryptainer, payloadCiphertext []byte, profileErrorLocation string, err error) {
	limits := common.DefaultEncryptorLimits()
	deviceProfile, err := core.LoadDeviceProfile(profileBytes, limits)
	if err != nil {
		return nil, nil, common.LocationOf(err), err
	}
	var metadata any
	if arguments.hasMetadataPath {
		tree, err := encoding.DecodeWACBORSubprofileDocument(metadataBytes, limits.MaxCBORNestingDepth())
		if err != nil {
			return nil, nil, "", err
		}
		metadata = encoding.ToNative(tree)
	}
	var payloadSink bytes.Buffer
	var flightboxFile flightboxFileBuffer
	options := core.EncryptorOptions{Format: arguments.format, Metadata: metadata, Hooks: hooks}
	if arguments.hasPayloadPath {
		options.PayloadSink = &payloadSink
	}
	if arguments.hasFlightboxPath {
		options.FlightboxFileDestination = &flightboxFile
	}
	encryptor, err := core.NewEncryptor(deviceProfile, options)
	if err != nil {
		return nil, nil, "", err
	}
	defer encryptor.Close()
	// Chunks of the given size, or one chunk, even for an empty payload
	chunkSize := uint64(len(payload))
	if arguments.chunkSize != 0 && arguments.chunkSize < chunkSize {
		chunkSize = arguments.chunkSize
	}
	offset := uint64(0)
	for {
		end := min(offset+chunkSize, uint64(len(payload)))
		if _, err := encryptor.Write(payload[offset:end]); err != nil {
			return nil, nil, "", err
		}
		offset = end
		if offset == uint64(len(payload)) {
			break
		}
	}
	finished, err := encryptor.FinalizeCryptainer()
	if err != nil {
		return nil, nil, "", err
	}
	if arguments.hasFlightboxPath {
		return flightboxFile.Bytes(), nil, "", nil
	}
	var cryptainerBuffer bytes.Buffer
	if _, err := finished.WriteTo(&cryptainerBuffer); err != nil {
		return nil, nil, "", err
	}
	if arguments.hasPayloadPath {
		payloadCiphertext = payloadSink.Bytes()
	}
	return cryptainerBuffer.Bytes(), payloadCiphertext, "", nil
}

func writeFile(path string, content []byte) error {
	file, err := hosttools.OpenOutputFile(path, true)
	if err != nil {
		return err
	}
	_, writeError := file.Write(content)
	closeError := file.Close()
	return errors.Join(writeError, closeError)
}

func encryptCryptainer(arguments []string) (*jsonOutput, error) {
	parsed, err := parseEncryptionArguments(arguments)
	if err != nil {
		return nil, err
	}
	profileBytes, profileError := hosttools.ReadFile(parsed.profilePath)
	payload, payloadError := hosttools.ReadFile(parsed.inputPath)
	var metadataBytes []byte
	var metadataError error
	if parsed.hasMetadataPath {
		metadataBytes, metadataError = hosttools.ReadFile(parsed.metadataPath)
	}
	if profileError != nil || payloadError != nil || metadataError != nil {
		fmt.Fprintln(os.Stderr, "Error: cannot read an input file, or out of memory")
		return nil, driverFailure
	}
	hooks := testsupport.NewDeterministicHooks(parsed.seed, parsed.time)

	cryptainer, payloadCiphertext, location, err := encryptDeterministically(parsed, hooks, profileBytes,
		metadataBytes, payload)
	if err == nil {
		var writeError error
		if parsed.hasPayloadPath {
			writeError = writeFile(parsed.payloadPath, payloadCiphertext)
		}
		switch {
		case writeError != nil:
		case parsed.hasFlightboxPath:
			writeError = writeFile(parsed.flightboxPath, cryptainer)
		default:
			writeError = writeFile(parsed.cryptainerPath, cryptainer)
		}
		if writeError != nil {
			fmt.Fprintln(os.Stderr, "Error: cannot write the output files")
			return nil, driverFailure
		}
	}
	output := &jsonOutput{}
	output.statusField(err)
	output.textField("location", location)
	output.integerField("random_call_count", uint64(hooks.CallCount))
	return output, nil
}

func buildInfo(arguments []string) (*jsonOutput, error) {
	if len(arguments) != 0 {
		return nil, usageFailure
	}
	information := flightbox.GetBuildInformation()
	output := &jsonOutput{}
	output.textField("implementation", information.Implementation)
	output.textField("version", information.Version)
	output.textField("backend", information.Backend)
	output.rawField("document_formats", `["`+strings.Join(information.DocumentFormats, `", "`)+`"]`)
	output.rawField("test_support", strconv.FormatBool(information.TestSupport))
	output.rawField("fips140_enabled", strconv.FormatBool(information.FIPS140Enabled))
	output.textField("fips140_version", information.FIPS140Version)
	output.textField("go_version", information.GoVersion)
	output.textField("status", statusOK)
	return output, nil
}

const usage = `Usage: wa_flightbox_test_driver SUBCOMMAND ARGUMENTS... (byte strings in hex, or @FILE)
  build-info
  symmetric-encrypt ALGO KEY IV_OR_NONCE PLAINTEXT
  hpke-seal x25519|ml-kem-768 PK RANDOMNESS INFO AAD PLAINTEXT
  ml-kem-encapsulate PK COINS
  cbor-decode CBOR
  serialize json|cbor symkey ALGO KEY IV_OR_NONCE
  serialize json|cbor shard WRITTEN_INDEX SHARD
  serialize json|cbor key-struct KEY_BYTES [METADATA_CBOR]
  wrap-key json|cbor ALGO PUBLIC_KEY KEY_BYTES [METADATA_CBOR]   (RSA_OAEP: PUBLIC_KEY = MODULUS:EXPONENT)
  load-profile PROFILE_FILE
  encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE [--output-payload FILE]
                     [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
  encrypt-cryptainer --profile FILE --input FILE --output-flightbox FILE
                     [--format cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
`

var subcommands = map[string]func([]string) (*jsonOutput, error){
	"build-info":         buildInfo,
	"symmetric-encrypt":  symmetricEncrypt,
	"hpke-seal":          hpkeSeal,
	"ml-kem-encapsulate": mlKEMEncapsulate,
	"cbor-decode":        cborDecode,
	"serialize":          serialize,
	"wrap-key":           wrapKey,
	"load-profile":       loadProfile,
	"encrypt-cryptainer": encryptCryptainer,
}

func run(commandLine []string) error {
	if len(commandLine) == 0 {
		return usageFailure
	}
	subcommand, found := subcommands[commandLine[0]]
	if !found {
		return usageFailure
	}
	output, err := subcommand(commandLine[1:])
	if err != nil {
		return err
	}
	return output.print()
}

func main() {
	commandLine, _ := hosttools.CommandLineArguments()
	err := run(commandLine)
	var failure driverError
	switch {
	case err == nil:
		return
	case errors.As(err, &failure) && failure == usageFailure:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsageError)
	default:
		os.Exit(exitFailure)
	}
}
