## Context

See proposal.md for the three findings.

- `encoding.Map` keeps its entries sorted bytewise by key (`value_tree.go`), which gives O(log n) lookups and a sorted Extended JSON output. Canonical WA-CBOR sorts by encoded key, that is by length first, then bytewise. `writeCBORMap` gets that order without allocating: for each distinct length, one pass finds the next length and one writes its keys.
- `decodeKeyEntries` (`internal/core/device_profile.go`) decodes the entries in order. For each one, it calls `findKeyEntry` over the previous ones, which compares the cipher algorithm, the keychain uid and `trusteeIdentitiesAreEqual` (`cryptoconf_validation.go`): same `trustee_type`, then same `keystore_uid` for authenticators or same `jsonrpc_url` for JSON-RPC APIs, compared by `leavesAreEqual` (nil, UUID or text, by kind). The first duplicate fails the load with `ErrInvalidProfile` at `trustee_public_keys[i]`. `findKeyEntry` is also used at encryption, to find the key of each layer.

## Goals / Non-Goals

**Goals:**
- Writing metadata and loading profiles in O(n log n) or better, with output bytes, errors and locations unchanged.

**Non-Goals:**
- A cap on the number of key entries of a profile, which would be a format change for every port.
- The C and Rust ports.
- The lookups of `findKeyEntry` at encryption: one per key cipher layer, bounded by the nesting and shard caps.

## Decisions

### D1. One sort for larger maps

For a map of at most 16 entries, `writeCBORMap` keeps its current loops, which cost at most 16 × 16 comparisons and allocate nothing; the writers of key structs rely on that. Above 16 entries, it builds a slice of entry indexes, sorts it with `slices.SortFunc` by (key length, key bytes), and writes in that order. A map of n entries already holds n values, so the slice costs less than the map itself. When all keys have the same length, the stored order is already canonical: a first pass checks it, and the sort is skipped.

Alternative: keep a cached length-ordered view in `Map`. Rejected: maps are built once and written a few times, and the cache would have to follow every insertion.

### D2. A Go map for duplicate key entries

`decodeKeyEntries` keeps a `map[keyEntryIdentity]struct{}`. `keyEntryIdentity` is a comparable struct of:
- the cipher algorithm;
- the keychain uid;
- the trustee type text;
- an identity leaf: its kind, and its text or UUID bytes, as compared by `leavesAreEqual`. For trustee types without identity, the leaf is empty.

Entries are inserted in order, so an entry already present fails the load at the same index as today. `findKeyEntry` stays for the lookups at encryption.

The identity struct is built from the same fields as `trusteeIdentitiesAreEqual`. A unit test checks that both agree: for each pair of the existing duplicate vectors, and for pairs differing in one field.

### D3. Documentation

- `NewInlineEncryptor`: "a map whose single key is an Extended JSON keyword (`$binary`, `$uuid`, …) gives ErrInvalidProfile", with the list of keywords from `document_tree_constraints.go`.
- `dependency_allowlist.txt`, x/text: "the Unicode NFC of output names (CLI specification section 2.5), in the encrypt-file tool and in the file helpers of package flightbox (`NormalizeCryptainerBasename`)".

## Risks / Trade-offs

- [The sorted path allocates for maps of more than 16 entries] → Metadata of that size is rare and already allocates its values. The key struct writers write small maps.
- [The time-bounded tests could be flaky on slow CI machines] → They compare times between runs of the same size rather than bounding them absolutely, and are skipped under `-short` and the race detector.

## Implementation notes

- Task 1.1: the test times the WA-CBOR writer (`SerializeToBytes` of a map value, in `internal/encoding`), not whole
  inline cryptainers. A first version timed `NewInlineEncryptor`, `FinalizeCryptainer` and `WriteTo` with 125,000
  keys of 7 characters, plus 3,000 longer keys: it passed on the former code (4.96 s with the 3,000 keys of one length,
  6.00 s with distinct lengths, a ratio of 1.2, on a loaded host), the conversion, copies and validation of each key
  costing far more than the passes of the writer (about 8 µs per key in the review's probe), and the keys of distinct
  lengths adding d²/2 bytes. The test therefore writes a map of 500,000 keys of 7 characters plus 2,000 longer keys,
  either of 2,000 distinct lengths or all of their average length, so that both maps have the same size and both
  take the sorted path: on Windows, 977 ms against 22 ms before the fix (fails), 22.5 ms against 23.9 ms after.
  `TestBothMapWritingPathsGiveTheCanonicalBytes` checks that the sorted path writes the bytes of the per-length
  passes, on 300 random maps of up to 300 entries; the writer vectors and the shared cryptainer vectors check the
  bytes too.
- Task 1.2, measured before the fix on Windows (Go 1.27.4, the host also running a WSL build): 12,500 entries
  (2.36 MB) 5.0 s, 25,000 (4.73 MB) 23.8 s, 50,000 (9.45 MB) 2 min 21 s, more than quadratic; after the fix 22 ms,
  46 ms and 97 ms. GO-6 is thus confirmed. The profiles are the sample `unused_entries` with N more X25519 entries of
  one keychain uid for N authenticators, so that each entry differs from the previous ones by its keystore uid only,
  the costliest comparison of a linear search. The test keeps the fastest of three loads per size.
- Both timing tests are skipped under `-short` and under the race detector, through a new
  `testsupport.RaceEnabled` constant set by build-tagged files.
- D1: the per-length passes and the sorted path are two functions, `writeCBORMapEntriesByLength` and
  `writeCBORMapEntriesSorted`, so that the test can compare them. The sort compares lengths then bytes, as the design
  says, although the stored bytewise order would allow a stable sort by length only.
- D2: `keyEntryIdentity` holds the trustee type and the identity leaf as `leafIdentity` values (present flag, kind,
  UUID, text). A leaf of another kind, which `leavesAreEqual` never finds equal, is identified by its address, so
  that the Go map keeps that behaviour; validated trustees have no such leaf. Task 1.3 checks every pair of entries
  of every shared sample that decodes, not only the duplicate vectors, and requires duplicates in
  `duplicate_entry_other_owner` and `duplicate_local_keyfactory_entry`; the constructed pairs also cover an absent
  owner, equal JSON-RPC URLs and two local keyfactories.
- D3: `NewInlineEncryptor` is the only constructor whose doc comment states the rule; the others refer to it.
