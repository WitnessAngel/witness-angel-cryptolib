// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package flightbox_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/flightbox"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// exampleDeviceProfile returns a device profile in WA-CBOR (one AES_CBC payload layer, its key wrapped by RSA_OAEP
// for an authenticator), as export_device_profile.py would write to a file.
func exampleDeviceProfile() []byte {
	samples, err := testsupport.LoadDeviceProfileSamples()
	if err != nil {
		log.Fatal(err)
	}
	for _, sample := range samples {
		if sample.Name == "minimal_rsa_authenticator" {
			return sample.CBOR
		}
	}
	log.Fatal("no sample profile")
	return nil
}

// The API walkthrough of the README: a profile loaded once, then an offloaded WA-CBOR cryptainer whose payload is
// copied from a reader. In a program, profileBytes comes from os.ReadFile, the payload writer and the cryptainer
// writer are files named "rec" + suffix + flightbox.OffloadedPayloadSuffix and "rec" + suffix.
func Example() {
	profileBytes := exampleDeviceProfile()
	// The profile is safe for concurrent use
	profile, err := flightbox.LoadDeviceProfile(profileBytes, flightbox.DefaultEncryptorLimits())
	if err != nil {
		log.Fatal(err)
	}

	var payloadFile, cryptainerFile bytes.Buffer
	metadata := map[string]any{"device_id": "fb-07", "sequence": int64(42)} // or nil
	// Step 1: every random draw happens here; NewInlineEncryptor keeps the ciphertext in the cryptainer instead
	encryptor, err := flightbox.NewOffloadedEncryptor(profile, metadata, &payloadFile, flightbox.EncryptorOptions{
		DocumentFormat: flightbox.FormatCBOR,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer encryptor.Close() // wipes the secrets if FinalizeCryptainer is not reached
	recording := strings.NewReader("a recording of 33 bytes, or more")
	if _, err := io.Copy(encryptor, recording); err != nil { // step 2
		log.Fatal(err)
	}
	finished, err := encryptor.FinalizeCryptainer() // end of step 2, and step 3
	if err != nil {
		log.Fatal(err)
	}
	if _, err := finished.WriteTo(&cryptainerFile); err != nil {
		log.Fatal(err)
	}

	cryptainer := finished.Cryptainer()
	fmt.Println("files:", "rec"+finished.CryptainerSuffix(),
		"rec"+finished.CryptainerSuffix()+flightbox.OffloadedPayloadSuffix)
	fmt.Println("state:", cryptainer["cryptainer_state"])
	fmt.Println("metadata:", cryptainer["cryptainer_metadata"])
	fmt.Println("payload ciphertext:", payloadFile.Len(), "bytes")

	// Errors are tested by kind
	_, err = encryptor.Write([]byte("too late"))
	fmt.Println("write after FinalizeCryptainer:", errors.Is(err, flightbox.ErrWrongState))
	// Output:
	// files: rec.crypt.cbor rec.crypt.cbor.payload
	// state: FINISHED
	// metadata: map[device_id:fb-07 sequence:42]
	// payload ciphertext: 48 bytes
	// write after FinalizeCryptainer: true
}

// The file helper writes the cryptainer file, and its payload file when offloaded, never overwriting a file.
func ExampleEncryptToFiles() {
	profile, err := flightbox.LoadDeviceProfile(exampleDeviceProfile(), flightbox.DefaultEncryptorLimits())
	if err != nil {
		log.Fatal(err)
	}
	directory, err := os.MkdirTemp("", "flightbox_example")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(directory)

	recording := strings.NewReader("a recording, typically an *os.File")
	files, err := flightbox.EncryptToFiles(profile, nil, recording, directory, "rec.mp4", flightbox.OffloadedLayout,
		flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(filepath.Base(files.CryptainerFile), filepath.Base(files.PayloadFile))

	_, err = flightbox.EncryptToFiles(profile, nil, strings.NewReader("again"), directory, "rec.mp4", flightbox.OffloadedLayout,
		flightbox.EncryptorOptions{DocumentFormat: flightbox.FormatCBOR})
	fmt.Println("second time:", errors.Is(err, fs.ErrExist))
	// Output:
	// rec.mp4.crypt.cbor rec.mp4.crypt.cbor.payload
	// second time: true
}

// A payload already in memory is encrypted into an inline cryptainer in one call.
func ExampleEncryptPayloadInOneCall() {
	profile, err := flightbox.LoadDeviceProfile(exampleDeviceProfile(), flightbox.DefaultEncryptorLimits())
	if err != nil {
		log.Fatal(err)
	}
	document, err := flightbox.EncryptPayloadInOneCall(profile, map[string]any{"device_id": "fb-07"},
		[]byte("a short reading"), flightbox.EncryptorOptions{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(bytes.Contains(document, []byte(`"cryptainer_state": "FINISHED"`)))
	// Output:
	// true
}

// Cryptainer metadata may come from a WA-CBOR document.
func ExampleDecodeMetadataFromCBOR() {
	// {"device_id": "fb-07"}
	metadata, err := flightbox.DecodeMetadataFromCBOR([]byte("\xa1\x69device_id\x65fb-07"),
		flightbox.DefaultEncryptorLimits())
	fmt.Println(metadata, err)
	// A float is outside the supported types
	_, err = flightbox.DecodeMetadataFromCBOR([]byte("\xa1\x61k\xf9\x3c\x00"), flightbox.DefaultEncryptorLimits())
	fmt.Println(errors.Is(err, flightbox.ErrUnsupportedType))
	// Output:
	// map[device_id:fb-07] <nil>
	// true
}
