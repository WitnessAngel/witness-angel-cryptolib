// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package hosttools

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go/internal/common"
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

	file, temporaryPath, ok := OpenTemporaryOutputFile(path)
	if !ok || temporaryPath != path+".tmp-000" {
		t.Fatal(temporaryPath)
	}
	secondFile, secondTemporaryPath, ok := OpenTemporaryOutputFile(path)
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
