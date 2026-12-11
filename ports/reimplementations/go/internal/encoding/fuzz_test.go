// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package encoding

import (
	"bytes"
	"testing"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

func addWACBORSeeds(f *testing.F) {
	vectors, err := testsupport.LoadWACBORSpecificationVectors()
	if err != nil {
		f.Fatal(err)
	}
	for _, vector := range vectors {
		f.Add([]byte(vector.CBOR))
	}
	samples, err := testsupport.LoadWriterExpectedOutputs()
	if err != nil {
		f.Fatal(err)
	}
	for _, sample := range samples {
		f.Add([]byte(sample.UnsortedInputCBOR))
	}
}

// FuzzWACBORSubprofileDecoder: any input ends in a tree or an error, never in a panic; an accepted tree is written
// back in canonical form, which decodes to the same tree and is a fixed point of the writer.
func FuzzWACBORSubprofileDecoder(f *testing.F) {
	addWACBORSeeds(f)
	f.Fuzz(func(t *testing.T, input []byte) {
		tree, err := DecodeWACBORSubprofileDocument(input, common.WACBORMaximumNestingDepth)
		if err != nil {
			if common.KindOf(err) == common.ErrInternalError {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		canonical := serialize(tree, common.FormatCBOR)
		again, err := DecodeWACBORSubprofileDocument(canonical, common.WACBORMaximumNestingDepth)
		if err != nil || !again.Equal(tree) {
			t.Fatalf("canonical form %x not decoded back: %v", canonical, err)
		}
		if !bytes.Equal(serialize(again, common.FormatCBOR), canonical) {
			t.Fatal("canonical form not a fixed point")
		}
		_ = serialize(tree, common.FormatExtendedJSON)
	})
}

// FuzzNativeMetadataConversion: a decoded map converted to native Go values and back gives the same tree, and the
// conversion of native values never panics.
func FuzzNativeMetadataConversion(f *testing.F) {
	addWACBORSeeds(f)
	f.Fuzz(func(t *testing.T, input []byte) {
		tree, err := DecodeWACBORSubprofileDocument(input, common.WACBORMaximumNestingDepth-1)
		if err != nil {
			return
		}
		converted, err := ConvertNativeMetadata(ToNative(tree), common.WACBORMaximumNestingDepth-1)
		if err != nil {
			t.Fatalf("decoded tree refused after conversion: %v", err)
		}
		if !converted.Equal(tree) {
			t.Fatal("conversion changed the tree")
		}
		if checkErr := CheckDocumentTreeConstraints(converted, common.WACBORMaximumNestingDepth-1); checkErr != nil {
			t.Fatalf("decoded tree breaks the constraints: %v", checkErr)
		}
	})
}
