## 1. Tests first

- [ ] 1.1 GO-4: add a test to `internal/encoding` (or `flightbox`), skipped under `-short` and `-race`. It writes inline WA-CBOR cryptainers with metadata of N keys of one length, then with N keys plus several thousand keys of distinct lengths. Take the sizes of the review's `cbor_map_probe/`, scaled down so that the fast case takes about a second. The test asserts that the ratio of the two times stays below 2. Check that it fails today, and record the times.
- [ ] 1.2 GO-6: generate profiles of 12,500, 25,000 and 50,000 distinct X25519 key entries, with a helper of the test or the shared samples' generator. Time `LoadDeviceProfile`, and record the times, which confirm the quadratic growth or not. Turn this into a test, skipped under `-short` and `-race`, asserting that each doubling of the count at most triples the time.
- [ ] 1.3 Add a unit test checking that `keyEntryIdentity` equality agrees with `findKeyEntry`:
  - for each duplicate vector of the shared device profile samples;
  - for pairs differing in one field: algorithm, keychain uid, trustee type, keystore uid, JSON-RPC URL, and the owner label, which must not count.

## 2. Implementation

- [ ] 2.1 `writeCBORMap` (design D1): keep the current loops up to 16 entries. Above that, sort entry indexes by (length, bytes) once and write in that order, skipping the sort when all keys have the same length. Verified by the writer vectors (`go test ./internal/encoding/...`), the shared cryptainer vectors and 1.1.
- [ ] 2.2 `decodeKeyEntries` (design D2): detect duplicates with a `map[keyEntryIdentity]struct{}`, keeping `findKeyEntry` for the lookups at encryption. Verified by the device profile sample vectors (statuses and locations), 1.2 and 1.3.
- [ ] 2.3 GO-5 (design D3): correct the doc comments of `NewInlineEncryptor` and of the constructors repeating it in `flightbox/encryptor.go`, and the x/text line of `dependency_allowlist.txt`. Verified by review, and by `check_dependency_allowlist.sh` still passing.

## 3. Wrap-up

- [ ] 3.1 CHANGELOG, Development section: faster canonical writing of large metadata maps and faster loading of large profiles in the Go port.
- [ ] 3.2 Run `ports/reimplementations/go/build_and_test_go.sh` on Windows and in WSL, `gofmt -l`, and `go vet ./...` with and without `-tags wa_test_driver`. Verified by no failure.
- [ ] 3.3 Mark GO-4, GO-5 and GO-6 as fixed in `___CODE_REVIEW_GO_PORT.md` (untracked, not committed), with the commits and the measured times.
- [ ] 3.4 Run `openspec validate fix-go-port-quadratic-costs-and-docs --strict`. Verified by it passing.
