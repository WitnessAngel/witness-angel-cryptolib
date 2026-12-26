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
