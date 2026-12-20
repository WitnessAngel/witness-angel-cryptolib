// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

// The file helpers (capability flightbox-encryptor-api, requirements "File helpers", "File helpers refuse to
// overwrite" and "Basename helpers"): file names, the bytes of the streaming calls, existing files left unchanged,
// and no file left behind by a failure.

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	} {
		if got := flightbox.CryptainerFileName(fileName.basename, fileName.format); got != fileName.expected {
			t.Errorf("%q %v: %q", fileName.basename, fileName.format, got)
		}
	}
	if flightbox.NormalizeCryptainerBasename("Clip.crypt.crypt") != "Clip.crypt" ||
		flightbox.NormalizeCryptainerBasename(".crypt") != "" {
		t.Fatal("one suffix only")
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
		format    flightbox.DocumentFormat
		offloaded bool
		files     []string
	}{
		{flightbox.FormatCBOR, true, []string{"clip.crypt.cbor", "clip.crypt.cbor.payload"}},
		{flightbox.FormatExtendedJSON, false, []string{"clip.crypt.json"}},
	} {
		directory := t.TempDir()
		files, err := flightbox.EncryptToFiles(profile, metadata, bytes.NewReader(payload), directory, "clip.CRYPT",
			variant.offloaded, deterministicOptions(variant.format))
		if err != nil {
			t.Fatal(err)
		}
		expectedPayloadFile := ""
		if variant.offloaded {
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
		if variant.offloaded {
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
		if variant.offloaded && !bytes.Equal(readTestFile(t, files.PayloadFile), payloadCiphertext.Bytes()) {
			t.Fatalf("%v: payload file", variant.format)
		}
	}
}

// Scenario "Existing cryptainer file", and an existing payload file: refused before anything is created, the existing
// file unchanged.
func TestEncryptToFilesRefusesExistingFiles(t *testing.T) {
	profile := loadExampleProfile(t)
	for _, existingName := range []string{"clip.crypt.cbor", "clip.crypt.cbor.payload"} {
		directory := t.TempDir()
		existingPath := filepath.Join(directory, existingName)
		if err := os.WriteFile(existingPath, []byte("previous"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, "clip", true,
			flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR})
		if !errors.Is(err, fs.ErrExist) || !errors.Is(err, flightbox.ErrSinkWriteFailure) ||
			!strings.Contains(err.Error(), existingName) {
			t.Fatalf("%s: %v", existingName, err)
		}
		if string(readTestFile(t, existingPath)) != "previous" {
			t.Fatalf("%s changed", existingName)
		}
		if names := listDirectory(t, directory); !slices.Equal(names, []string{existingName}) {
			t.Fatalf("files %v", names)
		}
	}
	// An inline cryptainer writes no payload file, hence does not mind one
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "clip.crypt.json.payload"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, "clip", false,
		flightbox.EncryptorOptions{}); err != nil {
		t.Fatal(err)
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
		source   io.Reader
		options  flightbox.EncryptorOptions
		check    func(error) bool
	}{
		{"refused metadata", []any{1}, strings.NewReader("payload"), flightbox.EncryptorOptions{},
			func(err error) bool { return errors.Is(err, flightbox.ErrInvalidProfile) }},
		{"failing source", nil, &failingReader{remaining: 200000}, flightbox.EncryptorOptions{},
			func(err error) bool { return err == errReading }},
		{"inline ciphertext too long", nil, strings.NewReader(strings.Repeat("x", 1000)),
			flightbox.EncryptorOptions{MaxInlineCiphertextSize: 100},
			func(err error) bool { return errors.Is(err, flightbox.ErrOutOfMemory) }},
	} {
		for _, offloaded := range []bool{false, true} {
			if failure.options.MaxInlineCiphertextSize != 0 && offloaded {
				continue
			}
			directory := t.TempDir()
			files, err := flightbox.EncryptToFiles(profile, failure.metadata, failure.source, directory, "clip",
				offloaded, failure.options)
			if !failure.check(err) || files != (flightbox.EncryptedFiles{}) {
				t.Errorf("%s, offloaded %v: %v", failure.name, offloaded, err)
			}
			if names := listDirectory(t, directory); len(names) != 0 {
				t.Errorf("%s, offloaded %v: files %v", failure.name, offloaded, names)
			}
		}
	}

	// A missing directory
	directory := t.TempDir()
	_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), filepath.Join(directory, "missing"),
		"clip", true, flightbox.EncryptorOptions{})
	if !errors.Is(err, fs.ErrNotExist) || !errors.Is(err, flightbox.ErrSinkWriteFailure) {
		t.Fatalf("missing directory: %v", err)
	}
}

func TestEncryptToFilesRefusesInvalidArguments(t *testing.T) {
	profile := loadExampleProfile(t)
	directory := t.TempDir()
	for _, basename := range []string{"", ".crypt", ".", "..", "..crypt.json", "dir/clip", "clip\x00",
		string(os.PathSeparator) + "clip"} {
		_, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader("payload"), directory, basename, true,
			flightbox.EncryptorOptions{})
		var libraryError *flightbox.Error
		if !errors.As(err, &libraryError) || libraryError.Kind != flightbox.ErrInvalidArgument ||
			libraryError.Location != "basename" {
			t.Errorf("basename %q: %v", basename, err)
		}
	}
	if _, err := flightbox.EncryptToFiles(profile, nil, nil, directory, "clip", true,
		flightbox.EncryptorOptions{}); !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Errorf("nil source: %v", err)
	}
	if _, err := flightbox.EncryptToFiles(profile, nil, strings.NewReader(""), directory, "clip", true,
		flightbox.EncryptorOptions{DocumentFormat: 2}); !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Errorf("invalid format: %v", err)
	}
	if _, err := flightbox.EncryptToFiles(nil, nil, strings.NewReader(""), directory, "clip", true,
		flightbox.EncryptorOptions{}); !errors.Is(err, flightbox.ErrInvalidArgument) {
		t.Errorf("nil profile: %v", err)
	}
	if names := listDirectory(t, directory); len(names) != 0 {
		t.Fatalf("files %v", names)
	}
}
