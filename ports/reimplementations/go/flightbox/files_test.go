// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The file helpers (capability flightbox-encryptor-api, requirements "File helpers", "File helpers refuse to
// overwrite" and "Basename helpers", and capability go-flightbox-encryptor, requirement "Go flightbox file helper"):
// file names, the bytes of the streaming calls, existing files left unchanged, and no file left behind by a failure.

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func TestBasenameHelpers(t *testing.T) {
	// Scenario "Normalization and file name"
	normalized := flightbox.NormalizeCryptainerBasename("Clip.CRYPT.JSON")
	if normalized != "Clip" || flightbox.CryptainerFileName(normalized, flightbox.FormatCBOR) != "Clip.crypt.cbor" {
		t.Fatalf("%q", normalized)
	}
	// The cases of the Java binding's cryptainerFileName
	for _, fileName := range []struct {
		basename string
		format   flightbox.DocumentFormat
		expected string
	}{
		{"Clip.CRYPT", flightbox.FormatCBOR, "Clip.crypt.cbor"},
		{"Clip.CRYPT", flightbox.FormatExtendedJSON, "Clip.crypt.json"},
		{"Clip.Crypt.Json", flightbox.FormatCBOR, "Clip.crypt.cbor"},
		{"Clip.crypt.CBOR", flightbox.FormatExtendedJSON, "Clip.crypt.json"},
		{"Clip", flightbox.FormatExtendedJSON, "Clip.crypt.json"},
		{"Clip.mp4", flightbox.FormatCBOR, "Clip.mp4.crypt.cbor"},
		{"Clip.crypt.crypt", flightbox.FormatCBOR, "Clip.crypt.crypt.cbor"},
		{"Clip.payload", flightbox.FormatCBOR, "Clip.payload.crypt.cbor"},
		{"日本.crypt", flightbox.FormatCBOR, "日本.crypt.cbor"},
		{"Clip.FLIGHTBOX", flightbox.FormatCBOR, "Clip.crypt.cbor"},
	} {
		if got := flightbox.CryptainerFileName(fileName.basename, fileName.format); got != fileName.expected {
			t.Errorf("%q %v: %q", fileName.basename, fileName.format, got)
		}
	}
	if flightbox.NormalizeCryptainerBasename("Clip.crypt.crypt") != "Clip.crypt" ||
		flightbox.NormalizeCryptainerBasename(".crypt") != "" ||
		flightbox.NormalizeCryptainerBasename(".flightbox") != "" {
		t.Fatal("one suffix only")
	}
	// The flightbox file suffix is stripped too, in any case, and FlightboxFileName appends it
	for basename, expected := range map[string]string{"Clip": "Clip.flightbox", "Clip.FlightBox": "Clip.flightbox",
		"Clip.crypt.CBOR": "Clip.flightbox", "Clip.mp4": "Clip.mp4.flightbox",
		"Clip.flightbox.flightbox": "Clip.flightbox.flightbox", "Clip.flightbox~": "Clip.flightbox~.flightbox"} {
		if got := flightbox.FlightboxFileName(basename); got != expected {
			t.Errorf("FlightboxFileName(%q): %q", basename, got)
		}
	}
}

func listDirectory(t *testing.T, directory string) []string {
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

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func deterministicOptions(format flightbox.DocumentFormat) flightbox.EncryptorOptions {
	return flightbox.EncryptorOptions{DocumentFormat: format,
		Hooks: testsupport.NewDeterministicHooks(3, testsupport.DefaultTime)}
}

// Scenario "Offloaded files", and its inline counterpart: the files hold what the streaming calls give.
func TestEncryptToFilesWritesTheFilesOfTheStreamingCalls(t *testing.T) {
	profile := loadExampleProfile(t)
	payload := bytes.Repeat([]byte("a recording "), 20000) // Beyond the size of the reads
	metadata := map[string]any{"device_id": "fb-07"}
	for _, variant := range []struct {
		format flightbox.DocumentFormat
		layout flightbox.CryptainerLayout
		files  []string
	}{
		{flightbox.FormatCBOR, flightbox.OffloadedLayout, []string{"clip.crypt.cbor", "clip.crypt.cbor.payload"}},
		{flightbox.FormatExtendedJSON, flightbox.InlineLayout, []string{"clip.crypt.json"}},
	} {
		directory := t.TempDir()
		files, err := flightbox.EncryptToFiles(profile, metadata, bytes.NewReader(payload), directory, "clip.CRYPT",
			variant.layout, deterministicOptions(variant.format))
		if err != nil {
			t.Fatal(err)
		}
		offloaded := variant.layout == flightbox.OffloadedLayout
		expectedPayloadFile := ""
		if offloaded {
			expectedPayloadFile = filepath.Join(directory, variant.files[1])
		}
		if files != (flightbox.EncryptedFiles{CryptainerFile: filepath.Join(directory, variant.files[0]),
			PayloadFile: expectedPayloadFile}) {
			t.Fatalf("%+v", files)
		}
		if names := listDirectory(t, directory); !slices.Equal(names, variant.files) {
			t.Fatalf("files %v", names)
		}

		var payloadCiphertext, cryptainer bytes.Buffer
		var encryptor *flightbox.Encryptor
		if offloaded {
			encryptor, err = flightbox.NewOffloadedEncryptor(profile, metadata, &payloadCiphertext,
				deterministicOptions(variant.format))
		} else {
			encryptor, err = flightbox.NewInlineEncryptor(profile, metadata, deterministicOptions(variant.format))
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := encryptor.Write(payload); err != nil {
			t.Fatal(err)
		}
		finished, err := encryptor.FinalizeCryptainer()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := finished.WriteTo(&cryptainer); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(readTestFile(t, files.CryptainerFile), cryptainer.Bytes()) {
			t.Fatalf("%v: cryptainer file", variant.format)
		}
		if offloaded && !bytes.Equal(readTestFile(t, files.PayloadFile), payloadCiphertext.Bytes()) {
			t.Fatalf("%v: payload file", variant.format)
		}
	}
}

// The flightbox file layout: a single file, holding what NewFlightboxFileEncryptor writes for the same chunk calls
// (reads of 64 KiB), in WA-CBOR whatever the valid document format given.
func TestEncryptToFilesWritesAFlightboxFile(t *testing.T) {
	profile := loadExampleProfile(t)
	payload := bytes.Repeat([]byte("a recording "), 20000)
	metadata := map[string]any{"device_id": "fb-07"}
	for _, format := range []flightbox.DocumentFormat{flightbox.FormatCBOR, flightbox.FormatExtendedJSON} {
		directory := t.TempDir()
		files, err := flightbox.EncryptToFiles(profile, metadata, bytes.NewReader(payload), directory,
			"clip.FLIGHTBOX", flightbox.FlightboxFileLayout, deterministicOptions(format))
		if err != nil {
			t.Fatal(err)
		}
		if files != (flightbox.EncryptedFiles{CryptainerFile: filepath.Join(directory, "clip.flightbox")}) {
			t.Fatalf("%+v", files)
		}
		if names := listDirectory(t, directory); !slices.Equal(names, []string{"clip.flightbox"}) {
			t.Fatalf("files %v", names)
		}
		expected := encryptFlightboxFileInPieces(t, profile, metadata, payload, 64*1024,
			deterministicOptions(flightbox.FormatCBOR))
		if !bytes.Equal(readTestFile(t, files.CryptainerFile), expected) {
			t.Fatalf("%v: flightbox file", format)
		}
	}
}

// Rule 14 of section 11.1 of the encryptor specification: the basename is converted to Unicode NFC (not NFKC) before
// its suffix is removed, a basename that is not valid UTF-8 being used as given, and the directory as given.
func TestFileHelpersUseNFCNames(t *testing.T) {
	const nfdName, nfcName = "Cafe\u0301", "Caf\u00e9"
	for basename, expected := range map[string]string{
		nfdName + ".CRYPT":         nfcName,
		nfcName:                    nfcName,
		"\u1112\u1161\u11ab.crypt": "\ud55c",
		"\ufb01le.flightbox":       "\ufb01le", // A compatibility character, kept
		nfdName + "\xff.crypt":     nfdName + "\xff",
	} {
		if got := flightbox.NormalizeCryptainerBasename(basename); got != expected {
			t.Errorf("NormalizeCryptainerBasename(%q): %q", basename, got)
		}
	}
	if flightbox.CryptainerFileName(nfdName, flightbox.FormatCBOR) != nfcName+".crypt.cbor" ||
		flightbox.FlightboxFileName(nfdName+".mp4") != nfcName+".mp4.flightbox" {
		t.Fatal("file names not in NFC")
	}

	profile := loadExampleProfile(t)
	for _, variant := range []struct {
		layout flightbox.CryptainerLayout
		files  []string
	}{
		{flightbox.OffloadedLayout, []string{nfcName + ".crypt.cbor", nfcName + ".crypt.cbor.payload"}},
		{flightbox.FlightboxFileLayout, []string{nfcName + ".flightbox"}},
	} {
		directory := filepath.Join(t.TempDir(), "Dossie\u0301r") // Used as given
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		files, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, nfdName,
			variant.layout, deterministicOptions(flightbox.FormatCBOR))
		if err != nil {
			t.Fatal(err)
		}
		if files.CryptainerFile != filepath.Join(directory, variant.files[0]) {
			t.Fatalf("%+v", files)
		}
		if names := listDirectory(t, directory); !slices.Equal(names, variant.files) {
			t.Fatalf("files %q", names)
		}
	}
}

// Scenario "Existing cryptainer file", and an existing payload, flightbox or temporary file: refused before anything
// is created, the existing file unchanged.
func TestEncryptToFilesRefusesExistingFiles(t *testing.T) {
	profile := loadExampleProfile(t)
	for _, existing := range []struct {
		name   string
		layout flightbox.CryptainerLayout
	}{
		{"clip.crypt.cbor", flightbox.OffloadedLayout},
		{"clip.crypt.cbor.payload", flightbox.OffloadedLayout},
		{"clip.flightbox", flightbox.FlightboxFileLayout},
		{"clip.flightbox~", flightbox.FlightboxFileLayout}, // A leftover temporary file
	} {
		directory := t.TempDir()
		existingPath := filepath.Join(directory, existing.name)
		if err := os.WriteFile(existingPath, []byte("previous"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, "clip",
			existing.layout, flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR})
		if !errors.Is(err, fs.ErrExist) || !errors.Is(err, flightbox.ErrSinkWriteFailure) ||
			!strings.Contains(err.Error(), existing.name) {
			t.Fatalf("%s: %v", existing.name, err)
		}
		if string(readTestFile(t, existingPath)) != "previous" {
			t.Fatalf("%s changed", existing.name)
		}
		if names := listDirectory(t, directory); !slices.Equal(names, []string{existing.name}) {
			t.Fatalf("files %v", names)
		}
	}
	// An inline cryptainer writes no payload file, hence does not mind one
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "clip.crypt.json.payload"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, "clip",
		flightbox.InlineLayout, flightbox.EncryptorOptions{}); err != nil {
		t.Fatal(err)
	}
}

// creatingReader gives its payload, and creates a file at path once a first read was given.
type creatingReader struct {
	payload io.Reader
	path    string
	created bool
}

func (reader *creatingReader) Read(p []byte) (int, error) {
	if !reader.created {
		reader.created = true
		if err := os.WriteFile(reader.path, []byte("other"), 0o644); err != nil {
			return 0, err
		}
	}
	return reader.payload.Read(p)
}

// Scenario "Rename without replacement": a flightbox file created by another process during the recording is left
// unchanged, and the temporary file deleted.
func TestEncryptToFilesDoesNotReplaceAFlightboxFileCreatedMeanwhile(t *testing.T) {
	profile := loadExampleProfile(t)
	directory := t.TempDir()
	finalPath := filepath.Join(directory, "clip.flightbox")
	source := &creatingReader{payload: bytes.NewReader(bytes.Repeat([]byte("x"), 200000)), path: finalPath}
	files, err := flightbox.EncryptToFiles(profile, nil, source, directory, "clip", flightbox.FlightboxFileLayout,
		flightbox.EncryptorOptions{})
	if !errors.Is(err, fs.ErrExist) || !errors.Is(err, flightbox.ErrSinkWriteFailure) ||
		files != (flightbox.EncryptedFiles{}) {
		t.Fatalf("%+v, %v", files, err)
	}
	if string(readTestFile(t, finalPath)) != "other" {
		t.Fatal("the other file changed")
	}
	if names := listDirectory(t, directory); !slices.Equal(names, []string{"clip.flightbox"}) {
		t.Fatalf("files %v", names)
	}
}

// failingReader gives some bytes, then fails.
type failingReader struct {
	remaining int
}

var errReading = errors.New("device unplugged")

func (reader *failingReader) Read(p []byte) (int, error) {
	if reader.remaining == 0 {
		return 0, errReading
	}
	length := min(len(p), reader.remaining)
	reader.remaining -= length
	return length, nil
}

func TestEncryptToFilesLeavesNoFileOnFailure(t *testing.T) {
	profile := loadExampleProfile(t)
	for _, failure := range []struct {
		name     string
		metadata any
		source   func() io.Reader
		options  flightbox.EncryptorOptions
		check    func(error) bool
	}{
		{"refused metadata", []any{1}, func() io.Reader { return strings.NewReader("payload") },
			flightbox.EncryptorOptions{},
			func(err error) bool { return errors.Is(err, flightbox.ErrInvalidProfile) }},
		{"failing source", nil, func() io.Reader { return &failingReader{remaining: 200000} },
			flightbox.EncryptorOptions{}, func(err error) bool { return err == errReading }},
		{"inline ciphertext too long", nil, func() io.Reader { return strings.NewReader(strings.Repeat("x", 1000)) },
			flightbox.EncryptorOptions{MaxInlineCiphertextSize: 100},
			func(err error) bool { return errors.Is(err, flightbox.ErrOutOfMemory) }},
	} {
		for _, layout := range []flightbox.CryptainerLayout{flightbox.InlineLayout, flightbox.OffloadedLayout,
			flightbox.FlightboxFileLayout} {
			if failure.options.MaxInlineCiphertextSize != 0 && layout != flightbox.InlineLayout {
				continue
			}
			directory := t.TempDir()
			files, err := flightbox.EncryptToFiles(profile, failure.metadata, failure.source(), directory, "clip",
				layout, failure.options)
			if !failure.check(err) || files != (flightbox.EncryptedFiles{}) {
				t.Errorf("%s, layout %v: %v", failure.name, layout, err)
			}
			if names := listDirectory(t, directory); len(names) != 0 {
				t.Errorf("%s, layout %v: files %v", failure.name, layout, names)
			}
		}
	}

	// A missing directory
	for _, layout := range []flightbox.CryptainerLayout{flightbox.OffloadedLayout, flightbox.FlightboxFileLayout} {
		directory := t.TempDir()
		_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"),
			filepath.Join(directory, "missing"), "clip", layout, flightbox.EncryptorOptions{})
		if !errors.Is(err, fs.ErrNotExist) || !errors.Is(err, flightbox.ErrSinkWriteFailure) {
			t.Fatalf("missing directory, layout %v: %v", layout, err)
		}
	}
}

func TestEncryptToFilesRefusesInvalidArguments(t *testing.T) {
	profile := loadExampleProfile(t)
	directory := t.TempDir()
	for _, layout := range []flightbox.CryptainerLayout{flightbox.OffloadedLayout, flightbox.FlightboxFileLayout} {
		for _, basename := range []string{"", ".crypt", ".flightbox", ".", "..", "..crypt.json", "dir/clip",
			"clip\x00", string(os.PathSeparator) + "clip"} {
			_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, basename,
				layout, flightbox.EncryptorOptions{})
			var libraryError *flightbox.Error
			if !errors.As(err, &libraryError) || libraryError.Kind != flightbox.ErrInvalidArgument ||
				libraryError.Location != "basename" {
				t.Errorf("layout %v, basename %q: %v", layout, basename, err)
			}
		}
		if _, err := flightbox.EncryptToFiles(profile, nil, nil, directory, "clip", layout,
			flightbox.EncryptorOptions{}); !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("nil source: %v", err)
		}
		if _, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader(""), directory, "clip", layout,
			flightbox.EncryptorOptions{DocumentFormat: 2}); !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("invalid format: %v", err)
		}
		if _, err := flightbox.EncryptToFiles(nil, nil, strings.NewReader(""), directory, "clip", layout,
			flightbox.EncryptorOptions{}); !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("nil profile: %v", err)
		}
	}
	for _, layout := range []flightbox.CryptainerLayout{-1, 3} {
		if layout.Valid() {
			t.Errorf("layout %v valid", layout)
		}
		if _, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader(""), directory, "clip", layout,
			flightbox.EncryptorOptions{}); !errors.Is(err, flightbox.ErrInvalidArgument) {
			t.Errorf("layout %v: %v", layout, err)
		}
	}
	if names := listDirectory(t, directory); len(names) != 0 {
		t.Fatalf("files %v", names)
	}
}

func TestEncryptToFilesRefusesColonsOnWindows(t *testing.T) {
	// On NTFS, "name:stream" opens the alternate data stream "stream" of the file "name", creating that file empty
	// if needed, so a colon in a basename is refused on Windows (section 3.3 of the command-line specification)
	if runtime.GOOS != "windows" {
		t.Skip("a colon is an ordinary character of file names on POSIX systems")
	}
	profile := loadExampleProfile(t)
	for _, layout := range []flightbox.CryptainerLayout{flightbox.InlineLayout, flightbox.OffloadedLayout,
		flightbox.FlightboxFileLayout} {
		for _, basename := range []string{"a:b", "existing:b", "rec_20:43.flightbox", "name:stream:$DATA"} {
			directory := t.TempDir()
			existingPath := filepath.Join(directory, "existing")
			if err := os.WriteFile(existingPath, []byte("previous"), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, basename,
				layout, flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR})
			var libraryError *flightbox.Error
			if !errors.As(err, &libraryError) || libraryError.Kind != flightbox.ErrInvalidArgument ||
				libraryError.Location != "basename" {
				t.Errorf("layout %v, basename %q: %v", layout, basename, err)
			}
			if names := listDirectory(t, directory); !slices.Equal(names, []string{"existing"}) {
				t.Errorf("layout %v, basename %q: files %v", layout, basename, names)
			}
			if string(readTestFile(t, existingPath)) != "previous" {
				t.Errorf("layout %v, basename %q: existing changed", layout, basename)
			}
			// A stream of "existing" can be opened under its path, a missing one cannot
			for _, name := range []string{flightbox.CryptainerFileName("existing:b", flightbox.FormatCBOR),
				flightbox.CryptainerFileName("existing:b", flightbox.FormatCBOR) + flightbox.OffloadedPayloadSuffix,
				flightbox.FlightboxFileName("existing:b"), flightbox.FlightboxFileName("existing:b") + "~"} {
				if _, err := os.Stat(filepath.Join(directory, name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("layout %v, basename %q: stream %s: %v", layout, basename, name, err)
				}
			}
		}
	}
}
