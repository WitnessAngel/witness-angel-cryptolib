// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package primitives

// The output lengths predicted before each Encrypt and Finish, which the chunk headers of flightbox files announce
// (section 11.1 of the flightbox file format specification): they equal what the streams output, for every input
// length from 0 to 40 after every pending length, and an overflow is reported.

import (
	"math"
	"testing"
)

func TestOutputLengthsEqualTheOutputs(t *testing.T) {
	for _, algo := range []SymmetricCipherAlgo{AESCBC, AESEAX, ChaCha20Poly1305} {
		for pendingLength := range AESBlockSize {
			for inputLength := range 41 {
				symkey, ok := SymkeyFromParts(algo, make([]byte, 32), make([]byte, algo.IVOrNonceLength()))
				if !ok {
					t.Fatal("invalid symkey parts")
				}
				stream, err := StartSymmetricCipherStream(symkey)
				if err != nil {
					t.Fatal(err)
				}
				output := make([]byte, 128)
				if _, err := stream.Encrypt(make([]byte, pendingLength), output); err != nil {
					t.Fatal(err)
				}
				predicted, fits := stream.OutputLength(inputLength)
				predictedFinal, finalFits := stream.FinalOutputLength(inputLength)
				written, err := stream.Encrypt(make([]byte, inputLength), output)
				if err != nil || !fits || !finalFits || predicted != written {
					t.Fatalf("%v, %d pending, %d bytes: %d written, %d predicted, %v", algo, pendingLength,
						inputLength, written, predicted, err)
				}
				var finalBlock [AESBlockSize]byte
				finalLength, _, err := stream.Finish(&finalBlock)
				if err != nil || predictedFinal != written+finalLength {
					t.Fatalf("%v, %d pending, %d bytes: %d written then %d, %d predicted", algo, pendingLength,
						inputLength, written, finalLength, predictedFinal)
				}
			}
		}
	}
	if _, fits := cbcWholeBlockLength(15, math.MaxInt-14, 0); fits {
		t.Fatal("an overflowing length fits")
	}
	if _, fits := cbcWholeBlockLength(0, math.MaxInt-15, 1); fits {
		t.Fatal("an overflowing final length fits")
	}
}
