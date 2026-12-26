## Why

The review of the Go port (`___CODE_REVIEW_GO_PORT.md`, 2026-12-26) found no security or interoperability fault, but three quality findings in its own code:

- **GO-4 (P3).** The canonical WA-CBOR map writer (`writeCBORMap`, `internal/encoding/wacbor_deterministic_writer.go`) makes two passes over all n entries of a map for each of its d distinct key lengths, a cost of O(n·d), about S^1.5 for metadata of size S. Metadata is written into the cryptainer and into every key struct, so the cost is paid several times. Measured: 500,000 keys of one length take 4.0 s; with 6,000 more keys of distinct lengths, 28.9 s. The 16 MiB head limit of flightbox files is checked only after this work.
- **GO-5 (P3).** Two documents contradict the code. The doc comment of `NewInlineEncryptor`, repeated by the other constructors, says that any single-key map whose key starts with `"$"` is refused, while the code refuses only the 8 Extended JSON keywords, as encryptor specification §5.4 requires. And `dependency_allowlist.txt` says that `golang.org/x/text` is used by the tools only, while package `flightbox` imports it through `hosttools` (`NormalizeCryptainerBasename`).
- **GO-6 (P3, suspected).** The uniqueness check of the key entries of a device profile (`findKeyEntry`, `internal/core/device_profile.go`) compares each entry with all the previous ones, O(n²). A profile of a few MiB can hold tens of thousands of X25519 entries. Profiles are trusted configuration, so this only matters to tools that load profiles they did not make.

## What Changes

- `writeCBORMap` writes a map of more than a few entries after one sort of its entries by (key length, key bytes), in O(n log n), with unchanged output bytes. Small maps keep the current allocation-free path.
- `decodeKeyEntries` detects duplicate key entries with a Go map keyed by the identity that `findKeyEntry` compares (cipher algorithm, keychain uid, trustee type, and keystore uid or JSON-RPC URL), so that loading is O(n). The first duplicate is reported at the same location as today.
- The doc comments of the encryptor constructors and the x/text line of `dependency_allowlist.txt` are corrected.
- Tests: a time-bounded test for metadata with thousands of distinct key lengths, and one for profiles of up to 50,000 distinct key entries, each measured before and after.

No format, API or error change. The C and Rust ports, whose profile loaders also scan linearly, are not changed: their profiles are small on microcontrollers, and the finding concerns Go.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `go-flightbox-encryptor`: a requirement on the cost of writing metadata and of loading device profiles.

## Impact

- Code: `ports/reimplementations/go/internal/encoding/wacbor_deterministic_writer.go` (`writeCBORMap`), `internal/core/device_profile.go` (`findKeyEntry`, `decodeKeyEntries`), and their tests.
- Docs: `flightbox/encryptor.go` (doc comments of `NewInlineEncryptor` and of the constructors that repeat it), `ports/reimplementations/go/dependency_allowlist.txt`, CHANGELOG.
- Order: independent of the other changes. `bound-rsa-exponent-and-warn-on-weak-profiles` touches other files of the Go port.
