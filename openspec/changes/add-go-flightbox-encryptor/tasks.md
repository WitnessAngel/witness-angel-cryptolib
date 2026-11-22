## 0. Prerequisites

- [ ] 0.1 Get the author's answers to the first two Open Questions of design.md (a Go consumer exists; `mlkemtest` in production is acceptable, else switch D9 to CIRCL), check that `add-rust-flightbox-encryptor` is archived (or that its `test_vectors/` and interop support are in their final form), and agree on the §10 subsection numbering with any other pending reimplementation change. Verify by recording the answers in design.md and by `openspec list` showing the state of the Rust change
- [ ] 0.2 Confirm with a Go 1.26 toolchain the APIs that design D3 to D9 rely on, on the versions to pin: `ecdh.X25519().NewPrivateKey` with a given scalar, `mlkemtest.Encapsulate768`, `hkdf.Extract`/`Expand`, `cipher.NewCTR` wrap-around, `fips140.Enforced`, `x/crypto/chacha20` `SetCounter` and its overflow behaviour, `filippo.io/bigmod` `NewModulus`/`Nat.Exp`/`Bytes` and the concurrent use of a `Modulus`. Verify with a throwaway program outside the repository, and update design.md where an API differs

## 1. Module skeleton

- [ ] 1.1 Create `reimplementations/go/` with the layout of design D2 (`go.mod` at `go 1.26.0`, empty packages with SPDX headers and package doc comments, the two `cmd/` mains, a `.gitignore`), and verify `go build ./...`, `go vet ./...` and `gofmt -l .` pass on Windows and on Linux with `CGO_ENABLED=0`
- [ ] 1.2 Write `internal/testsupport` (splitmix64 generator and incrementing clock identical to the C driver's, loaders for the JSON files of `reimplementations/rust/test_vectors/`), and verify a test that the generator's first outputs for seeds 0 and 1 equal those of the C driver's `encrypt-cryptainer` draws, and that every vector file loads

## 2. Dependencies

- [ ] 2.1 Add `golang.org/x/crypto` and `filippo.io/bigmod` at pinned versions, commit `go.sum`, write `dependency_allowlist.txt` (module, licence, reason) from `go list -deps -f '{{with .Module}}{{.Path}}{{end}}' ./...`, and the allowlist check of design D4. Verify the check passes, and fails naming the module when an unlisted one is imported temporarily

## 3. Errors, hooks, limits and encoding

- [ ] 3.1 Implement the public error model (`ErrorKind` with `StatusName()` for every C status, `Error` with `Location`, `Is`, `Unwrap`), `PlatformHooks` and `SystemHooks`, and `Limits` with the ranges of design D11. Verify unit tests on every status name, on `errors.Is`/`errors.As`, and on the refusal of a CBOR depth of 65
- [ ] 3.2 Implement the secret buffer (growth by allocate, copy, clear, drop; `clear` on release), and verify white-box tests that the old block is zeroed after growth and the buffer after release
- [ ] 3.3 Implement the value tree, the cryptoconf clone and the document tree constraints (keyword maps, depth with the metadata limit, UTF-8), and verify unit tests for a clone that does not alias its source, and each rejection with its location
- [ ] 3.4 Implement the constant-time base64 encoder and the Extended JSON writer (design D10), and verify the RFC 4648 §10 vectors, a comparison of the encoder with `encoding/base64` on random inputs of 0 to 300 bytes, and every Extended JSON expected output of `writer_expected_outputs.json`, including `"Café ☕"`, U+E000 against U+1F600 key order and a non-BMP character
- [ ] 3.5 Implement the WA-CBOR deterministic writer, and verify every CBOR expected output of `writer_expected_outputs.json` and the deterministic in-sub-profile vectors of `wacbor_specification_vectors.json`
- [ ] 3.6 Implement the WA-CBOR sub-profile decoder (accepted, unsupported and invalid classes of the C decoder, length checks before allocation, depth counter), and verify every vector of `wacbor_specification_vectors.json` with its expected class, and a test that a 1 KiB input claiming a 2^60-byte string fails without allocating it
- [ ] 3.7 Implement the native metadata conversion and `DecodeMetadataFromCBOR` (design D11 types, copy at creation, cyclic maps reported as nesting too deep), and verify unit tests for every accepted Go type, each rejected type with its location, a self-containing map, and a caller mutation after conversion
- [ ] 3.8 Add the native fuzz targets for the decoder and the metadata converter, seeded with the WA-CBOR vectors, and verify a 10-minute run of each on Linux without failure

## 4. Primitives

- [ ] 4.1 Implement UUID0 and symkey generation (spec §3.2, §3.3, draw sizes of the C library), and verify layout tests with a fixed clock and the deterministic generator, including the zero time prefix without a clock
- [ ] 4.2 Implement AES-256-CBC with PKCS#7, CMAC and EAX over `crypto/aes` and `crypto/cipher`, and verify SP 800-38A CBC and CTR (with the counter wrap-around vector), SP 800-38B CMAC, the EAX reference outputs, and one-shot against 1/15/16/17-byte chunked equivalence
- [ ] 4.3 Implement streamed ChaCha20-Poly1305 over `x/crypto/chacha20` and `poly1305` with 64-bit counts and the RFC 8439 limit (design D8), and verify RFC 8439 single-call and multi-update, the empty stream, equality with `chacha20poly1305.Seal` on random lengths and splits, and the invalid-argument error at the limit with a preset byte count
- [ ] 4.4 Implement the raw RSA operation over `filippo.io/bigmod` and the OAEP-SHA-512 encoding with 60-byte chunking (design D5, D7), and verify the fixed-seed OAEP vector, the raw RSA vectors up to 4096 bits, chunk counts for 0, 60, 61 and 121-byte inputs, the 2047-bit exponent of the `rsa_large_coprime_exponent` sample, `rsa.DecryptOAEP(sha512)` opening chunks made with generated 2048 and 4096-bit keys, and `go test -race` with 16 goroutines sharing one modulus
- [ ] 4.5 Implement HKDF usage, the HPKE base-mode seal and the DHKEM X25519 KEM (given scalar, all-zero check), and verify RFC 5869, RFC 9180 A.2.1 sequence 0, and `hpke.Open` with `DHKEM(ecdh.X25519())` opening seals with empty info and AAD
- [ ] 4.6 Implement the ML-KEM-768 KEM through `mlkemtest.Encapsulate768` with hook coins (design D9), and verify the ML-KEM known answers, the pycryptodome encapsulations of `primitive_vectors.json`, and `hpke.Open` with `MLKEM768()` opening seals
- [ ] 4.7 Implement Shamir over GF(2^128) (spec §3.7, branch-free multiplication, coefficients highest degree first per chunk), and verify recombination with a test-only Lagrange interpolation for k = 1, k = n and k < n, shard lengths and indices, and the injected-coefficients vector from pycryptodome
- [ ] 4.8 Implement the public key constraints (RSA bounds, parity, `3 <= e < n`, `gcd(n, e) = 1`; canonical and non-low-order X25519; ML-KEM-768 modulus check) and asymmetric key wrapping (key struct in the cryptainer's format, three algorithms, cipherdict shapes), and verify each accepted and rejected key sample of `device_profile_samples.json`, and 2 RSA-OAEP chunks for a WA-CBOR `AES_CBC` key struct without metadata against 6 in Extended JSON

## 5. Device profile and flightbox core

- [ ] 5.1 Implement cryptoconf validation and error locations (mirror of `CRYPTOCONF_SCHEMA_PYTHON`, output fields rejected, legacy alias, both-keys rejection, mandatory root keychain uid, key cipher nesting depth, signature rejection, in the C check order), and verify every invalid sample of `device_profile_samples.json` with its expected status and location
- [ ] 5.2 Implement `LoadDeviceProfile` (root map, format string, entries, trustee identity, uniqueness, unused entries, key constraints, layer-to-key resolution, precomputed RSA moduli), add the profile loader fuzz target, and verify every valid and invalid sample, and a 10-minute fuzz run without failure
- [ ] 5.3 Implement the key cipher layers (spec §6.2 to §6.5, draws in the §6.8 order), and verify in each format that a nested sample has the nesting of spec §6.7, read back with a test-only reader, and that a recording hook sees the draw sequence of the spec scenario "Draws counted"
- [ ] 5.4 Implement cryptainer base generation (spec §6.1), and verify every root and layer field after creation in each format, including the legacy `payload_signatures: []` rename and `key_ciphertext_format` in WA-CBOR only
- [ ] 5.5 Implement the payload pipeline (internal slices, per-layer streaming, CBC remainder, final flush order of spec §7.2, offloaded writer or inline buffer with the optional size limit), and verify chunked and one-shot outputs are identical for 1 to 3 mixed layers, and `testing.AllocsPerRun` of 0 for 4 KiB writes
- [ ] 5.6 Implement finalization and the `Encryptor` (design D11: options, metadata checks before any draw, FIPS 140-only refusal, states, failed state, `io.Writer`, `io.ReaderFrom`, `Finalize`, `FinishedCryptainer.WriteTo`, idempotent `Close`, `secret.Do` under the `runtimesecret` build tag), and verify unit tests for the wrong state after finalization, the failed state after a writer error with the wrapped error, a random hook failure with nothing written, metadata mutation after creation, and `GODEBUG=fips140=only` refusing creation without any draw
- [ ] 5.7 Verify robustness: white-box wiping checks after finalization and after aborted creations; no secret of a deterministic run in any error message; allocations from creation to finalization equal for 4 KiB and 64 MiB offloaded payloads in 4 KiB writes and in one write, within a fixed margin; 16 parallel encryptors on one profile under `go test -race`
- [ ] 5.8 Write the README's API walkthrough as a runnable `Example` test in the `flightbox` package, and verify `go test ./flightbox -run Example` passes and `go doc ./flightbox` lists only the intended API

## 6. Host tools and parity

- [ ] 6.1 Implement `wa_flightbox_encrypt_file_cli` (arguments, naming, `--force` replacement once complete, refusal of outputs that are inputs, payload-first write order, cleanup, exit statuses of the C tool), and verify by a manual run on a corpus-derived profile that it writes both files in each format, normalizes `Clip.CRYPT`, and refuses an existing output without `--force`
- [ ] 6.2 Implement `wa_flightbox_test_driver` with every subcommand of the C driver, the same JSON outputs and status names, the C driver's deterministic generator and clock, and `build-info` of design D15. Verify each subcommand on one sample input by comparing its output with the C or Rust driver's on the same input
- [ ] 6.3 Verify byte parity early: with the same seed and time, the Go driver and the Rust and C drivers produce identical cryptainers and payloads for corpus profiles `01_single_layer` and `05_mixable` of `2026_cbor_key_ciphertexts`, in each format, inline and offloaded; and the `linux/386` Go driver gives the same bytes as the `linux/amd64` one. Fix or record each difference in design.md, aligning on the C library for unspecified choices

## 7. Interoperability suite

- [ ] 7.1 Update the docstrings and the "not found" message of `reimplementations/c-language/tests/interop/c_flightbox_interop_support.py` to name Go builds, and verify that the suite still passes with the C and Rust builds alone
- [ ] 7.2 Run the whole suite against the Go tools, alone and then with the C and Rust builds, and verify every test passes: WA-CBOR conformance and the differential decoder test, symmetric vectors, asymmetric interop, cryptainer interop with strict validation, re-encoding equality, format conversion and withheld shard keys, every rejection with its status and location, and parity between Go and every other build

## 8. Build, CI and documentation

- [ ] 8.1 Write `reimplementations/go/build_and_test_go.sh` (design D16: `gofmt`, `go vet`, allowlist, `go mod verify`, tests with and without `-race`, `GOARCH=386` tests, the `runtimesecret` variant, fuzz smoke runs, `CGO_ENABLED=0` cross-builds for every pair of the spec, the 386/amd64 `cmp`, pinned `govulncheck`, `interop_build_dirs.txt`), and verify it runs green on Linux or WSL, and that it fails when `govulncheck` is pointed at a module version with a known vulnerability
- [ ] 8.2 Add the `go_flightbox` tox environment and the `go-flightbox` CI job (two Go releases, `GOTOOLCHAIN=local`, `WA_REQUIRE_ALL_STEPS=1`), and verify `tox -e go_flightbox` is green locally and the job passes on a pushed branch
- [ ] 8.3 Write `reimplementations/go/README.md` with the contents of design D17, and verify its commands run as written on a clean checkout
- [ ] 8.4 Add the "Go profile" subsection and the "Go choice" column to section 10 of `docs/flightbox_specifications/flightbox_encryptor_specification.md`, update the references to the notes' section number across the repository and the mention of Go in the specification's scope, add the CHANGELOG entry, and verify `tox -e doc` still builds
- [ ] 8.5 Run `openspec validate add-go-flightbox-encryptor --strict`, `tox -e py`, `tox -e c_flightbox`, `tox -e rust_flightbox` and `tox -e go_flightbox`, and verify everything passes before marking the change complete
