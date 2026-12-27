// This file is part of Witness Angel Cryptolib
// SPDX-FileCopyrightText: Copyright Prolifik SARL
// SPDX-License-Identifier: GPL-2.0-or-later

package core

// The cost of loading device profiles with many key entries (GO-6): the uniqueness check of the entries must not
// compare each entry with all the previous ones, and the identities it compares are those of findKeyEntry.

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/common"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/encoding"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/primitives"
	"github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go/internal/testsupport"
)

// profileWithX25519Entries returns the sample unused_entries with count more X25519 entries, of one keychain uid,
// for as many authenticators: each new entry differs from the previous ones by its keystore uid only, the most
// costly comparison for a linear search.
func profileWithX25519Entries(t testing.TB, count int) []byte {
	t.Helper()
	document := readDocument(t, common.FormatCBOR, sampleCBOR(t, "unused_entries"))
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.PublicKey().Bytes()
	keyEntries := document.Get("trustee_public_keys")
	keychainUID := common.UUID{0x0e, 0x0e, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}
	for index := range count {
		keystoreUID := common.UUID{0x0a, 0x0a, 0, 0, 0, 0, 0x40, 0, 0x80}
		binary.BigEndian.PutUint32(keystoreUID[12:], uint32(index))
		trustee := encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "trustee_type", Value: encoding.NewText("authenticator")},
			encoding.MapEntry{Key: "keystore_uid", Value: encoding.NewUUID(keystoreUID)},
			encoding.MapEntry{Key: "keystore_owner", Value: encoding.NewText("owner")}))
		keyEntries.Items = append(keyEntries.Items, encoding.NewMapValue(encoding.NewMap(
			encoding.MapEntry{Key: "trustee", Value: trustee},
			encoding.MapEntry{Key: "keychain_uid", Value: encoding.NewUUID(keychainUID)},
			encoding.MapEntry{Key: "key_algo", Value: encoding.NewText("ECIES_X25519")},
			encoding.MapEntry{Key: "public_key", Value: encoding.NewBytes(publicKey)})))
	}
	return encoding.SerializeToBytes(document, common.FormatCBOR)
}

// fastestLoadingTime returns the shortest of three loads of a profile.
func fastestLoadingTime(t testing.TB, profileCBOR []byte, expectedEntryCount int) time.Duration {
	t.Helper()
	fastest := time.Duration(-1)
	for range 3 {
		start := time.Now()
		profile, err := LoadDeviceProfile(profileCBOR, common.DefaultEncryptorLimits())
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if len(profile.keyEntries) != expectedEntryCount {
			t.Fatalf("%d key entries instead of %d", len(profile.keyEntries), expectedEntryCount)
		}
		if fastest < 0 || elapsed < fastest {
			fastest = elapsed
		}
	}
	return fastest
}

func TestLoadingTimeOfProfilesGrowsLinearly(t *testing.T) {
	if testing.Short() || testsupport.RaceEnabled {
		t.Skip("timing test, skipped under -short and the race detector")
	}
	baseEntryCount := len(loadSample(t, "unused_entries").keyEntries)
	var previous time.Duration
	for _, count := range []int{12_500, 25_000, 50_000} {
		profileCBOR := profileWithX25519Entries(t, count)
		elapsed := fastestLoadingTime(t, profileCBOR, baseEntryCount+count)
		t.Logf("%d X25519 entries (%d bytes): %v", count, len(profileCBOR), elapsed)
		// Each doubling of the count at most triples the time (it quadruples it with a quadratic check)
		if previous > 0 && elapsed > 3*previous {
			t.Errorf("%d entries: %v, more than 3 times the %v of half as many", count, elapsed, previous)
		}
		previous = elapsed
	}
}

// identitiesAgreeWithFindKeyEntry checks that two entries have the same keyEntryIdentity exactly when findKeyEntry
// takes one for the other, and returns whether they do.
func identitiesAgreeWithFindKeyEntry(t *testing.T, what string, entryA, entryB keyEntry) bool {
	t.Helper()
	identical := identityOfKeyEntry(&entryA) == identityOfKeyEntry(&entryB)
	found := findKeyEntry([]keyEntry{entryA}, entryB.trustee, entryB.keychainUID, entryB.cipherAlgo) == 0
	if identical != found {
		t.Errorf("%s: identities equal %v, findKeyEntry %v", what, identical, found)
	}
	return found
}

func TestKeyEntryIdentitiesAgreeWithFindKeyEntry(t *testing.T) {
	// Every pair of entries of the shared samples that decode, the duplicate vectors included
	duplicateSamples := map[string]bool{}
	for _, sample := range deviceProfileSamples(t) {
		document, err := encoding.DecodeWACBORSubprofileDocument(sample.CBOR, common.WACBORMaximumNestingDepth)
		if err != nil || document.Kind != encoding.KindMap || !isArray(document.Get("trustee_public_keys")) {
			continue
		}
		var entries []keyEntry
		for _, keyEntryMap := range document.Get("trustee_public_keys").Items {
			if entry, kind := decodeKeyEntry(keyEntryMap, &errorLocationPath{}); kind == ok {
				entries = append(entries, entry)
			}
		}
		for indexB := range entries {
			for indexA := range indexB {
				if identitiesAgreeWithFindKeyEntry(t, fmt.Sprintf("%s, entries %d and %d", sample.Name, indexA,
					indexB), entries[indexA], entries[indexB]) {
					duplicateSamples[sample.Name] = true
				}
			}
		}
	}
	for _, name := range []string{"duplicate_entry_other_owner", "duplicate_local_keyfactory_entry"} {
		if !duplicateSamples[name] {
			t.Errorf("no duplicate entries found in %s", name)
		}
	}

	// Pairs differing in one field
	keychainUID := common.UUID{0x0e, 0x0e, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}
	otherUID := common.UUID{0x0e, 0x0e, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 2}
	newTrustee := func(pairs ...string) *encoding.Value {
		m := encoding.NewMap()
		for index := 0; index < len(pairs); index += 2 {
			if pairs[index] == "keystore_uid" {
				uid := keychainUID
				if pairs[index+1] == "other" {
					uid = otherUID
				}
				m.Set("keystore_uid", encoding.NewUUID(uid))
			} else {
				m.Set(pairs[index], encoding.NewText(pairs[index+1]))
			}
		}
		return encoding.NewMapValue(m)
	}
	authenticator := newTrustee("trustee_type", "authenticator", "keystore_uid", "same", "keystore_owner", "Alice")
	jsonrpcAPI := newTrustee("trustee_type", "jsonrpc_api", "jsonrpc_url", "https://a.example/")
	reference := keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519, trustee: authenticator}
	for _, variant := range []struct {
		what     string
		entryA   keyEntry
		entryB   keyEntry
		expected bool
	}{
		{"same entry", reference, reference, true},
		{"algorithm", reference, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.RSAOAEP,
			trustee: authenticator}, false},
		{"keychain uid", reference, keyEntry{keychainUID: otherUID, cipherAlgo: primitives.ECIESX25519,
			trustee: authenticator}, false},
		{"trustee type", reference, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "local_keyfactory")}, false},
		{"keystore uid", reference, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "authenticator", "keystore_uid", "other", "keystore_owner",
				"Alice")}, false},
		{"owner label", reference, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "authenticator", "keystore_uid", "same", "keystore_owner",
				"Bob")}, true},
		{"owner absent", reference, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "authenticator", "keystore_uid", "same")}, true},
		{"JSON-RPC URL", keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519, trustee: jsonrpcAPI},
			keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
				trustee: newTrustee("trustee_type", "jsonrpc_api", "jsonrpc_url", "https://b.example/")}, false},
		{"same JSON-RPC URL", keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: jsonrpcAPI}, keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "jsonrpc_api", "jsonrpc_url", "https://a.example/")}, true},
		{"local keyfactories", keyEntry{keychainUID: keychainUID, cipherAlgo: primitives.ECIESX25519,
			trustee: newTrustee("trustee_type", "local_keyfactory")}, keyEntry{keychainUID: keychainUID,
			cipherAlgo: primitives.ECIESX25519, trustee: newTrustee("trustee_type", "local_keyfactory")}, true},
	} {
		if found := identitiesAgreeWithFindKeyEntry(t, variant.what, variant.entryA, variant.entryB); found !=
			variant.expected {
			t.Errorf("%s: findKeyEntry %v", variant.what, found)
		}
	}
}
