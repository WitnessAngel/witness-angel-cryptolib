## Context

See proposal.md for the motivation and its stated assumption. The algorithm is specified by `docs/flightbox_specifications/flightbox_encryptor_specification.md` ("the spec" below, with section numbers), the input by `docs/flightbox_specifications/flightbox_device_profile_specification.md`, and the documents by `docs/specifications/wa_cbor_document_format.md`. Two implementations of the same feature set exist: the C library (archived change `add-c-flightbox-encryptor`) and the Rust workspace (change `add-rust-flightbox-encryptor`, cited below as "R-D1" to "R-D14"). Both keep three layers, an algorithmic core, portable composite constructions, and a thin set of primitives fully determined by their inputs, all randomness coming from one platform hook. This port keeps that layering, for the reasons of R-D5 (byte parity), plus Go-specific ones given in D5.

Constraints that shape the design, as verified on 2026-11-22 (sources at the end of this section):

- **Go releases.** Go 1.26.0 was released on 2026-02-10 and Go 1.27.0 on 2026-08-19; the latest minor releases are 1.26.11 and 1.27.4 (2026-11-10). Each major release is supported until two newer ones are out, so Go 1.26 is supported until Go 1.28 (expected February 2027).
- **What the standard library gives**, at Go 1.26/1.27: `crypto/aes` and `crypto/cipher` (CBC, CTR), `crypto/sha256`, `crypto/sha512`, `crypto/hmac`, `crypto/hkdf` (`Extract`, `Expand`, `Key`, generic over the hash), `crypto/ecdh` (X25519), `crypto/mlkem` (ML-KEM-768 and 1024), `crypto/mlkem/mlkemtest` (derandomized encapsulation, new in 1.26), `crypto/hpke` (new in 1.26), `crypto/rsa` with `EncryptOAEPWithOptions` (new in 1.26), `crypto/fips140` with `Enforced()` and `WithoutEnforcement()` (new in 1.26), and the experimental `runtime/secret` (1.26, behind `GOEXPERIMENT=runtimesecret`).
- **What it does not give**: a public ChaCha20, Poly1305 or ChaCha20-Poly1305 (they live in `golang.org/x/crypto`; the proposal to move `chacha20poly1305` into the standard library, golang/go#76294, is not in the 1.27 release notes), EAX, CMAC, Shamir, a raw RSA public operation, or a constant-time big-integer type (`math/big` is variable-time; the constant-time `bigmod` is internal).
- **Randomness in the standard library.** Since Go 1.26 the random parameter of `rsa.GenerateKey`, `rsa.EncryptPKCS1v15`, `ecdh.Curve.GenerateKey`, `ecdsa` signing and key generation, `dsa.GenerateKey` and `rand.Prime` is ignored, a secure source being always used; `testing/cryptotest.SetGlobalRandom(t *testing.T, seed uint64)` replaces every implicit source for the duration of a test, from a seed (not from a caller's reader), and its documentation warns that "the way cryptographic algorithms use randomness is generally not specified and may change over time". `rsa.EncryptOAEP` still honours its reader: in 1.26 and 1.27 it reads exactly `hash.Size()` bytes with `io.ReadFull` (`drbg.ReadWithReader`, no `randutil.MaybeReadByte` there), but only for exponents `E` that are odd and at most 2^31 − 1, `E` being an `int`. `crypto/hpke` draws its ephemeral X25519 key and calls `mlkem.EncapsulationKey768.Encapsulate()`, which takes no randomness argument; only unexported test hooks override them. `mlkemtest.Encapsulate768(ek, random)` takes the 32 bytes, is documented "It must only be used for known-answer tests", and returns an error in FIPS 140-only mode.
- **`crypto/hpke` matches §3.5.** Its pure `MLKEM768()` KEM has identifier `0x0041`, `enc` is the ML-KEM ciphertext and the shared secret is the ML-KEM shared key without any KDF step, as pycryptodome 4.2 does; `DHKEM(ecdh.X25519())` is `0x0020`; `HKDFSHA256()` and `ChaCha20Poly1305()` are provided; `Seal(pk, kdf, aead, info, plaintext)` uses an empty AAD and returns `enc || ciphertext`. It can therefore open the library's seals in tests (D6), but cannot produce them deterministically.
- **FIPS 140-3.** `GOFIPS140` selects a frozen Go Cryptographic Module (v1.0.0, CMVP certificate #5247; v1.26.0, certificate #5581, announced as available from Go 1.26.12 and 1.27.5, which were not yet released on 2026-11-22). `GODEBUG=fips140=only` makes non-approved algorithms return errors or panic, and is described by the Go team as "a best effort mode meant for testing [...] not intended to be used in production". In that mode `crypto/ecdh` refuses X25519 keys, `crypto/rsa` refuses readers other than `crypto/rand.Reader`, and `mlkemtest` refuses derandomized encapsulation.
- **Timing.** `crypto/aes` documents that it is not constant-time except with hardware AES (AES-NI on amd64, MSA on s390x, as examples). `crypto/rsa` private-key operations are constant-time; its public operation uses `bigmod.ExpShortVarTime`, constant-time in the base. `x/crypto/chacha20` documents that `XORKeyStream`'s time depends on the counter value (public).
- **The interop suite** (`reimplementations/c-language/tests/interop/`) is already implementation-aware: a build is any directory listed in `WA_FLIGHTBOX_C_BUILD_DIR` holding `wa_flightbox_test_driver` and `wa_flightbox_encrypt_file_cli`; its identity is (`implementation` from `build-info`, `backend`); the parity test compares one build per identity; allocator diagnostics are asserted for C builds only.
- **Shared vectors.** `reimplementations/rust/test_vectors/` holds JSON vectors generated from wacryptolib, pycryptodome and the C generators (backend conformance, primitives, writer outputs, WA-CBOR specification vectors, device profile samples), kept fresh by a pytest check. One valid profile sample, `rsa_large_coprime_exponent`, has a 2047-bit public exponent. *(Corrected 2026-11-22, task 4.4: its exponent is n − 2 for a 2048-bit modulus, so 2048 bits long; the comment of the C generator `generate_device_profile_samples.py` says 2047. The Go test checks `e = n − 2` and the raw operation against `math/big`.)*
- **The development machine** is Windows; no Go toolchain is installed there at the time of writing, so nothing in this design was compiled or probed. CI is GitHub Actions running tox.
- **API probe (task 0.2, 2026-11-22)**, with Go 1.27.4 and 1.26.11 on windows/amd64, `golang.org/x/crypto` v0.59.0 (pulling `golang.org/x/sys` v0.50.0) and `filippo.io/bigmod` v0.1.0, from a throwaway program outside the repository: `ecdh.X25519().NewPrivateKey` takes any 32-byte scalar (clamping in the ladder: the RFC 7748 vectors pass), and `ECDH` returns an error on a low-order remote point; `mlkemtest.Encapsulate768(ek, coins)` returns `(sharedKey, ciphertext, err)`, matches the ML-KEM vector of `backend_conformance_vectors.json`, and refuses coins other than 32 bytes; `mlkem.NewEncapsulationKey768` refuses coefficients >= q; `hkdf.Extract(h, secret, salt)` (secret first) and `hkdf.Expand(h, prk, info string, length)` pass RFC 5869 case 1; `cipher.NewCTR` wraps modulo 2^128 across calls split mid-block; the composition of D8 equals `chacha20poly1305.Seal` on RFC 8439; `chacha20.Cipher.SetCounter(2^32 − 1)` allows one more 64-byte block, then `XORKeyStream` panics with "chacha20: counter overflow"; `bigmod` raw RSA matches both raw RSA vectors (2048 and 4096 bits, `Bytes` giving `k` bytes) and `math/big`. Under `GODEBUG=fips140=only`, `fips140.Enforced()` is true, `ecdh` refuses X25519 at `NewPrivateKey`, `mlkemtest` refuses derandomized encapsulation, `hkdf` refuses secrets shorter than 112 bits and `x/crypto/chacha20poly1305.New` fails, while `x/crypto/chacha20` still works: refusing creation up front (D12) is confirmed necessary.

Sources: go.dev/doc/go1.26, go.dev/doc/go1.27, go.dev/doc/devel/release, go.dev/doc/security/fips140, pkg.go.dev pages of `crypto/rsa`, `crypto/hpke`, `crypto/mlkem/mlkemtest`, `crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/rand`, `crypto/fips140`, `runtime/secret`, `testing/cryptotest` (all at go1.27.4), `golang.org/x/crypto/chacha20` and `poly1305` (v0.59.0, 2026-11-11), `filippo.io/bigmod` (v0.1.0, 2025-05-08), and the sources on the `release-branch.go1.26` and `release-branch.go1.27` branches of `crypto/internal/fips140/drbg/rand.go`, `crypto/internal/fips140/rsa/{rsa,pkcs1v22}.go`, `crypto/internal/fips140/aes/ctr.go`, `crypto/rsa/fips.go`, `crypto/ecdh/x25519.go`, `crypto/hpke/pq.go`, `crypto/mlkem/mlkemtest/mlkemtest.go`.

## Goals / Non-Goals

**Goals:**
- A library a Go program embeds, with idiomatic interfaces (`io.Writer`, `io.WriterTo`, `errors.Is`), that builds with `CGO_ENABLED=0` for every listed `GOOS`/`GOARCH`.
- The same observable behaviour as the C and Rust libraries: same accepted profiles, same error categories and locations, same bytes under deterministic randomness.
- The standard library for every primitive it has, and as few modules as possible beyond it.
- Reuse of the existing assets (specifications, JSON vectors, interop suite) instead of new copies.

**Non-Goals:**
- A public crypto backend interface (R-D3). On the targeted hosts, hardware AES is reached through the standard library's own assembly; a pluggable backend would only add surface. The primitives stay behind one internal package, so that one can be added later.
- Single-format builds (R-D12): their purpose is code size on microcontrollers; on a host the second writer costs a few tens of kilobytes in a multi-megabyte binary.
- Using the standard library's composites (`rsa.EncryptOAEP`, `crypto/hpke`, `mlkem.Encapsulate`) on the production path (D5). They are used as test oracles.
- Decryption, key generation, signatures, digests, a cryptoconf-and-PEM input (Open Questions), a FIPS-approved subset (D12), TinyGo.

## Decisions

### D1. A Go reimplementation, compared with the alternatives

The author asked for a Go implementation; the alternatives were weighed honestly, against the use the proposal assumes (a Go program on a Linux host embedding the encryptor):

| Option | For | Against |
|---|---|---|
| **Go reimplementation** (this change) | Native library, memory-safe parsing, static binaries for any `GOOS`/`GOARCH` with no C toolchain, standard-library crypto maintained by the Go security team, the interop suite reused as is | A third full implementation to maintain beside C and Rust (about 6,000 lines of Go and tests, estimate); `x/crypto` and one more module; AES not constant-time on cores without AES instructions (D13) |
| **cgo over the C library** | No new crypto code; parity with C by construction; validated backends (wolfCrypt) available | Loses the main reason to use Go: cgo needs a C cross-compiler and C library per target, and binaries are no longer trivially static; the memory-unsafe C parser runs in the Go process; wolfCrypt brings GPL-3.0 or a commercial licence; two build systems |
| **Shipping the Rust or C host tools** | Exists today, zero new code, already tested by the interop suite; Rust's `x86_64`/`aarch64`/`armv7` musl targets give static binaries | A command-line program, not a library: a Go program would spawn a process per recording and pass files; cross-building Rust for several Linux targets needs a linker per target (or `cross`); no Go API for metadata, errors or streaming from memory |
| **CPython wacryptolib on the host** | The reference itself, already running on the Raspberry Pi Zero 2 W of the Witness Angel apps | A Python runtime and pycryptodome on the device; not embeddable in Go |

The Go reimplementation is the only option that gives a Go library without cgo. If no Go program were going to embed the encryptor, shipping the Rust host tools would be cheaper. The author settled the question on 2026-11-22: Go gets a reimplementation, and is the only language to get one, the others (TypeScript through WebAssembly, Java and Kotlin through a thin Java wrapper, Swift) using bindings to the Rust or C library.

### D2. Module layout and naming

```
reimplementations/go/
  go.mod                  module github.com/WitnessAngel/witness-angel-cryptolib/reimplementations/go, go 1.26.0
  go.sum                  committed
  README.md               integration guide (D17)
  dependency_allowlist.txt  modules allowed in the build graph, with licence and reason (D16)
  flightbox/              the public package: DeviceProfile, Encryptor, FinishedCryptainer, options, limits,
                          hooks, errors, metadata types, DocumentFormat and its suffix
  internal/core/          the flightbox algorithm (spec §6-§9), no crypto code: base generation, key cipher layers,
                          payload pipeline, finalization, cryptoconf validation, error locations
  internal/encoding/      value tree, document tree constraints, WA-CBOR sub-profile decoder, device profile,
                          WA-CBOR deterministic writer, Extended JSON writer, constant-time base64, UTF-8 checks
  internal/primitives/    the only package importing crypto: AES-CBC with PKCS#7, CMAC, EAX, streamed
                          ChaCha20-Poly1305, OAEP-SHA-512 and its chunking, raw RSA, HPKE seal with its two KEMs,
                          Shamir GF(2^128), UUID0, symkey generation, public key constraints, secret buffers
  internal/testsupport/   splitmix64 generator and incrementing clock of the C driver, vector file loaders
  cmd/wa_flightbox_encrypt_file_cli/
  cmd/wa_flightbox_test_driver/
  build_and_test_go.sh    the whole matrix (D16)
```

Names follow the Rust tree where it maps to Go (files `cryptainer_base_generation.go`, `hpke_base_mode_seal.go`...), so that the three implementations read side by side, and source files carry the same spec section references. Go conventions apply to identifiers (`flightbox.LoadDeviceProfile`, `Encryptor.Finalize`). Commands keep the C tools' names, which the interop suite looks for. The module root holds no package: its last path element, `go`, is a keyword and cannot be a package name.

Implementation deviations from this layout (2026-11-22), forced by Go's ban on import cycles, which the single Rust crate does not have:
- an extra `internal/common/` package holds the error model, the limits, the platform hooks interface, the document format type and `UUID`, which every internal package needs; package `flightbox` re-exports them as type aliases and constants (`type Error = common.Error`, `const ErrMissingPublicKey = common.ErrMissingPublicKey`...), so the public API is the one of D11;
- the device profile loader sits in `internal/core/` beside the cryptoconf validation it calls, not in `internal/encoding/`, since it also needs the public key constraints of `internal/primitives/`, which itself builds cipherdicts with `internal/encoding/`;
- the secret byte buffer sits in `internal/encoding/`, as in the Rust tree, since the writers serialize secrets into it;
- an extra `internal/hosttools/` package holds what the two commands share (file reading, exclusive and temporary output files, cryptainer file naming, ASCII-only format names, hex and decimal arguments), as the `lib.rs` of the Rust host tools and `wa_tool_common.c` do; the CLI otherwise uses the public API, except for the metadata file, decoded with the internal decoder so that a WA-CBOR array keeps the C tool's "cryptainer creation failed" context rather than "invalid metadata".

Alternative considered: one package with everything exported from the root. Rejected: `internal/` keeps the primitives and codecs out of the supported API while letting the test driver reach them, which Rust needed a hidden `internals` module for (R-D14).

### D3. Crypto per primitive

| Primitive | Source | Randomness | Timing | In the Go Cryptographic Module |
|---|---|---|---|---|
| AES-256 block, CBC, CTR | `crypto/aes`, `crypto/cipher` (CTR wraps modulo 2^128 per `add128` in `fips140/aes/ctr.go`, as §3.4 needs) | none | constant-time only with AES instructions (D13) | yes |
| CMAC, EAX | own code over `cipher.Block` and `cipher.NewCTR` | none | as AES | no (own code) |
| ChaCha20, Poly1305 | `golang.org/x/crypto/chacha20` and `poly1305`, composed per RFC 8439 (D8) | none | constant-time ARX; time depends on the public counter | no |
| SHA-256, SHA-512, HMAC-SHA256 | `crypto/sha256`, `crypto/sha512`, `crypto/hmac` | none | constant-time | yes |
| HKDF-SHA256 | `crypto/hkdf.Extract` and `Expand` (info is a `string`, converted from the labeled bytes) | none | constant-time | yes |
| X25519 | `ecdh.X25519().NewPrivateKey(32 hook bytes)`, `PrivateKey.PublicKey()`, `PrivateKey.ECDH()` (errors on an all-zero result) | injected through the scalar | constant-time Montgomery ladder over the fiat field | code inside, algorithm not approved; refused under `fips140=only` |
| ML-KEM-768 encapsulation | `mlkem.NewEncapsulationKey768` then `mlkemtest.Encapsulate768(ek, 32 hook bytes)` (D9) | injected | constant-time | yes, but derandomized encapsulation refused under `fips140=only` |
| RSA public operation | `filippo.io/bigmod`: `NewModulus(n)`, `Nat.Exp(m, e bytes, n)` (D7) | none | constant-time in the base (the OAEP block) and in the exponent value | no |
| OAEP-SHA-512 encoding, 60-byte chunks | own code (§3.5 step by step), seeds from the hook | injected | constant-time apart from public lengths | no |
| HPKE base-mode seal | own code (§3.5) over the rows above | through the KEMs | — | no |
| Shamir over GF(2^128) | own code, branch-free shift-and-xor multiplication | injected coefficients | constant-time by construction (not guaranteed by the compiler) | no |
| Public key checks | own code; `math/big` for `gcd(n, e)` on public values | none | variable-time, on public data | — |

### D4. Dependency policy and minimum Go version

- **Minimum Go 1.26** (`go 1.26.0` in `go.mod`, no `toolchain` line), because of `mlkemtest` and `fips140.Enforced()`. CI tests the oldest and newest supported releases (1.26.x and 1.27.x). The minimum is raised when a release leaves support, in a CHANGELOG entry.
- **Standard library first.** Beyond it, the build graph (the packages actually compiled, `go list -deps`, not the whole `go list -m all` module graph, which includes test-only requirements of `x/crypto`) may only contain:
  - `golang.org/x/crypto` (`chacha20`, `poly1305`, `internal/alias`), BSD-3-Clause, maintained by the Go team;
  - `golang.org/x/sys` (`cpu`, pulled by `x/crypto` for feature detection; `windows`, for the write-through renaming of the encrypt-file tool, added on 2026-11-23), BSD-3-Clause;
  - `filippo.io/bigmod`, BSD-3-Clause, a re-export of the standard library's internal `bigmod` by its author, the former Go security lead.

  The exact list is confirmed at implementation time (task 2.1) and written to `dependency_allowlist.txt`; a script fails when `go list -deps -f '{{.Module}}'` shows anything else (D16).
- **`x/crypto/poly1305` is deprecated** for general use ("a cryptographic building block that is not safe for general purpose use"): that is exactly the use made here, under `chacha20poly1305`-equivalent composition. The `staticcheck` deprecation warning, if `staticcheck` is used, is suppressed in that one file with a comment.

Alternative considered: standard library only. Impossible without writing ChaCha20 and Poly1305 by hand (the standard library vendors `x/crypto/chacha20poly1305` for TLS and HPKE but does not export it) and a constant-time modular exponentiation. Writing ChaCha20 and Poly1305 is a few hundred lines, but replaces code the Go team maintains and fuzzes with code nobody else uses; rejected. Copying the standard library's `bigmod` into `internal/` (pure-Go `purego` variant, BSD-3-Clause) is the fallback if `filippo.io/bigmod` stops being maintained (Risks).

### D5. Byte parity with C and Rust, and why the composites are written here

Byte parity under the deterministic generator is a goal, as in R-D5: it is the strongest test that three implementations read the spec the same way, and the suite already has it. It needs every random value to come from the hook, in the order and sizes of the C library (spec requirement "Randomness under caller control"). The standard library's composites fail that test, each for its own reason:

- `crypto/hpke`: the ephemeral X25519 key and the ML-KEM coins come from the runtime's source, injectable only by `cryptotest.SetGlobalRandom` inside a `go test` and from a seed, not from the C driver's splitmix64 stream. Unusable for the test driver, and the library could not honour its own hook.
- `mlkem.EncapsulationKey768.Encapsulate()`: no randomness argument.
- `rsa.EncryptOAEPWithOptions(SHA-512)`: does read exactly 64 bytes per call from the given reader in 1.26 and 1.27, so it would give parity today. It is still rejected, for two reasons: it refuses public exponents above 2^31 − 1, while the device profile capability accepts any odd `3 <= e < n` and the valid sample `rsa_large_coprime_exponent` would then be accepted at load and fail at encryption (or the Go loader would disagree with C and Rust); and Go 1.26 just made the reader of `EncryptPKCS1v15` and of every key generator ignored, with the explicit warning that the use of randomness "may change over time", so relying on the reader of `EncryptOAEP` would make parity depend on an unpromised behaviour.

So the composites are written in `internal/primitives`, from the spec's step-by-step text, over primitives whose randomness is either absent or passed as bytes: OAEP over SHA-512 and the raw operation of D7; HPKE over `crypto/ecdh` with a given scalar, `crypto/hkdf` and the ChaCha20-Poly1305 of D8; ML-KEM through `mlkemtest` (D9). This is what C and Rust do too. The standard library's composites become oracles (D14): `rsa.DecryptOAEP` with SHA-512 opens our chunks, `hpke.Open` opens our seals, `x/crypto/chacha20poly1305` one-shot equals our streaming output.

### D6. HPKE: hand-written, checked against `crypto/hpke`

The seal of §3.5 is written once with a KEM interface of two implementations (DHKEM X25519 and ML-KEM-768), sharing the key schedule and the single `Seal` with sequence number 0, as R-D1's `hpke_base_mode_seal.rs`. The DHKEM checks the all-zero shared secret itself (as Rust does), in addition to `ECDH()`'s error, both mapped to the key-constraint error, which avoids the C/Rust discrepancy noted in R-D14 for keys that profiles cannot carry anyway.

Facts checked against `crypto/hpke` (go1.27.4): KEM `0x0041` for `MLKEM768()`, `enc` = ML-KEM ciphertext, shared secret used as is; `0x0020` DHKEM(X25519, HKDF-SHA256). Since the ML-KEM KEM identifier comes from `draft-ietf-hpke-pq` and Go may follow later draft revisions while wacryptolib is pinned to pycryptodome 4.2's choices (§3.5), the oracle test is a cross-check, not the reference: the reference remains wacryptolib decrypting the output and the pycryptodome-derived vectors. If a future Go release changes `MLKEM768()`, the oracle test is the one that changes, not the library.

### D7. Raw RSA through `filippo.io/bigmod`

`n` is loaded with `bigmod.NewModulus(modulus bytes)` (which, at v0.1.0, accepts even moduli, only refusing 0 and 1, while `Exp` panics on an even modulus: the profile loader has already refused even moduli, and the raw operation checks oddness again before `Exp`, returning the invalid-argument error; checked in task 0.2), the OAEP block with `Nat.SetBytes(em, n)` (which rejects `em >= n`; impossible since `em` starts with a zero byte), and the result is `Nat.Exp(m, exponent bytes, n).Bytes(n)`, which writes exactly `k` bytes, leading zeros kept (§11.1 rule 21). `Exp` is constant-time in the base and in the value of the exponent; it is slower than `ExpShortVarTime` for `e = 65537` by a small constant (3-byte exponent), which is negligible against the per-chunk SHA-512 work. The modulus is precomputed once per profile key and shared read-only between goroutines; whether `bigmod.Modulus` is safe for concurrent reads is checked in task 4.4 (the standard library shares it across `PublicKey` uses), else one is built per wrapping. Task 0.2 found its fields written only by `newModulus`, so it is read-only once built, and 16 goroutines sharing one gave the vector outputs.

Alternatives considered: `math/big.Int.Exp`, variable-time in the base, which is the secret OAEP block (rejected); `crypto/rsa` (D5); `cloudflare/circl` (no exported constant-time modular exponentiation for this use; not checked further); vendoring `bigmod` (the fallback of D4).

### D8. Streamed ChaCha20-Poly1305

`chacha20.NewUnauthenticatedCipher(key, nonce)`; block 0 gives the 32-byte Poly1305 key (`XORKeyStream` over 64 zero bytes, the last 32 discarded and wiped), then `SetCounter(1)`; ciphertext bytes are fed to `poly1305.New(&key)` as they are produced; at the end, zero padding to 16 bytes, then the little-endian 64-bit AAD length (0) and ciphertext length. Byte counts are `uint64` on every platform. Before each write, the layer checks that the total stays within (2^32 − 1) × 64 bytes, the RFC 8439 limit with the counter starting at 1, and returns the invalid-argument error otherwise, before `x/crypto` would panic on counter overflow. One-shot key wrapping and HPKE use the same code with a single update, so there is one ChaCha20-Poly1305 in the library; the oracle test compares it with `chacha20poly1305.New(key).Seal` on the RFC 8439 vector and on random lengths, including empty input and multi-update splits.

### D9. ML-KEM encapsulation from hook coins through `mlkemtest`

`mlkemtest.Encapsulate768` is `ML-KEM.Encaps_internal` with caller-given `m`, which is what FIPS 203 `ML-KEM.Encaps` does after drawing `m` from an approved RBG. Fed from a CSPRNG hook, it is cryptographically equivalent to `Encapsulate()`. Its documentation says it "must only be used for known-answer tests", which this use contradicts in letter; it is in the standard library, under the Go 1 compatibility promise, so it cannot disappear, and its only behavioural restriction is the FIPS 140-only refusal that D12 handles up front. The call is confined to one function of `internal/primitives`, with a comment stating the deviation, and the README states it.

Alternatives considered:
- `Encapsulate()` in production and `mlkemtest` in the test driver only: two code paths, the tested one not being the shipped one, and the library's hook would no longer govern every draw. Rejected.
- `cloudflare/circl`'s ML-KEM, whose encapsulation takes a seed: a large extra dependency for one function, outside the standard library's audit and FIPS work. Kept as the fallback if the author refuses the `mlkemtest` deviation (Open Questions).

### D10. Value tree and codecs

The data model is a small sum type in `internal/encoding` (null, bool, int64, text, bytes, UUID, array, map with sorted entries), as R-D6, the cryptoconf being cloned into it, which gives the alias-free deep copy of §6.6. Public metadata is accepted as native Go values (D11) and converted into that tree once, with the type, UTF-8, keyword-map and depth checks; a cyclic native map is caught by the depth limit and reported as nesting too deep.

Both writers stream to a buffered `io.Writer` and order keys their own way: code point order for Extended JSON, which is Go's native byte-wise string order of UTF-8 (unlike JavaScript, Java or C#, §2.1), and encoded-bytes order for WA-CBOR. The Extended JSON writer escapes as §2.1 (lowercase `\uXXXX`, surrogate pairs, `/` unescaped, ASCII output). The WA-CBOR sub-profile decoder is written by hand with the accepted, unsupported and invalid classes of the C decoder, lengths checked against the remaining input before any allocation (so a decoded profile allocates at most a constant factor of its size), and an explicit depth counter.

Alternatives considered: `encoding/json` (writes non-ASCII raw, escapes `<`, `>`, `&` and U+2028/2029, compact separators: not byte-exact) and `fxamacker/cbor` (has core deterministic encoding, but the WA-CBOR rules and the C decoder's error categories would need as much code around it, for a dependency). Rejected, as in R-D6.

### D11. Public API, lifecycle, errors, limits and memory

```go
limits := flightbox.DefaultLimits()                        // or flightbox.NewLimits(...) (error above 64 CBOR levels)
profile, err := flightbox.LoadDeviceProfile(profileBytes, limits)   // immutable, safe for concurrent use

encryptor, err := flightbox.NewEncryptor(profile, flightbox.EncryptorOptions{
	Format:      flightbox.FormatCBOR,                     // default FormatExtendedJSON
	Metadata:    map[string]any{"device_id": "fb-07", "sequence": int64(42)},  // or a decoded WA-CBOR map, or nil
	PayloadSink: payloadFile,                              // io.Writer: offloaded; nil: inline
	Hooks:       nil,                                      // nil: flightbox.SystemHooks (crypto/rand, time.Now)
})                                                         // step 1: every random draw happens here
if err != nil { return err }
defer encryptor.Close()                                    // wipes secrets; idempotent; harmless after Finalize
if _, err := io.Copy(encryptor, recording); err != nil {   // step 2: io.Writer and io.ReaderFrom
	return err
}
finished, err := encryptor.Finalize()                      // end of step 2 and step 3
if err != nil { return err }
_, err = finished.WriteTo(cryptainerFile)                  // io.WriterTo
flightbox.FormatCBOR.CryptainerSuffix()                    // ".crypt.cbor"
```

- **Hooks**: `type PlatformHooks interface { FillRandom(p []byte) error; UnixTimeInTenThousandthsOfSecond() (uint64, bool) }`. `SystemHooks` uses `crypto/rand.Read`, which, per its current documentation, never returns an error and crashes the program irrecoverably if the OS source fails; the hook therefore cannot report a randomness failure on the default path, which the README states. Hooks are only called inside `NewEncryptor`.
- **Metadata types**: `nil`, `bool`, all signed and unsigned integer types within the signed 64-bit range, `string`, `[]byte` (copied), `flightbox.UUID` (`[16]byte`), `[]any`, `map[string]any`; anything else (floats, `time.Time`, structs, other map types) gives the unsupported-type error with its location. `flightbox.DecodeMetadataFromCBOR(bytes, limits)` returns such a map. *Implementation note (2026-11-22): it uses the device profile decoder, so a top-level item that is neither a map nor an array is a decoding error, as for profiles, and an array is refused as an invalid profile error.*
- **Lifecycle**: Go cannot reject a write after `Finalize` at compile time, unlike R-D7; the encryptor has a state, and a call in the wrong state, or any call after a failure, returns the wrong-state error and writes nothing. `Write` processes data in internal slices of `PayloadProcessingSliceSize` bytes (default 4096, a multiple of 16) through preallocated buffers, so steady-state writes allocate nothing (`testing.AllocsPerRun` = 0) and offloaded memory is independent of the payload and of the write sizes. `ReadFrom` reads into the same buffers. *Implementation notes (2026-11-22): the slice size must also be at most 2^30, so that the scratch blocks stay addressable with a 32-bit `int`; `ReadFrom` reads into one extra block of the slice size, allocated at its first call and cleared after each, and an error of the reader fails the encryptor and is returned as is, as `io.Copy` callers expect, while writer errors are wrapped in the sink-write-failure error.*
- **Errors**: `type ErrorKind int` implementing `error`, with `StatusName()` giving the C name (`WA_STATUS_INVALID_PROFILE`); `type Error struct { Kind ErrorKind; Location string; Err error }` with `Is(target)` matching its kind and `Unwrap()` returning the writer's or hook's error. `errors.Is(err, flightbox.ErrMissingPublicKey)` is the documented test. The kinds are those of §5.5 and of the C library, except that Go cannot recover from allocation failure (the runtime aborts), so `ErrOutOfMemory` is only returned when an inline ciphertext would exceed the optional `MaxInlineCiphertextSize` (0, unlimited, by default), the README saying to use offloaded payloads beyond a few megabytes.
- **Limits**: `Limits{MaxKeyCipherNestingDepth: 8 (1-64), MaxCBORNestingDepth: 64 (8-64), MaxRSAModulusBits: 4096 (2048-8192)}`, as in the Rust library.
- **Concurrency**: no global mutable state; `DeviceProfile` immutable; an `Encryptor` is not safe for concurrent use, like `hash.Hash`, which the doc comment states.
- **Panics**: none on any input; the library does not `recover()` at its boundary, since a panic would be a bug to fix, not an error to report; fuzzing (D14) checks the parsing code.

### D12. FIPS 140-3 mode

Of the required algorithms, only AES, SHA-2, HMAC, HKDF and ML-KEM run inside the Go Cryptographic Module, and ML-KEM only through the derandomized entry point that `fips140=only` refuses; X25519 is in the module's code but not approved; ChaCha20, Poly1305, EAX, CMAC, OAEP padding, the raw RSA operation and Shamir are outside it. A cryptainer therefore can never be a FIPS-approved product, and the library claims nothing.

- `GODEBUG=fips140=only` (`fips140.Enforced()`): `NewEncryptor` fails with the unsupported-feature error before any draw. Failing later would surface as an error from `ecdh` or `mlkemtest` halfway through step 1, or not at all for the `x/crypto` and own code, which `fips140=only` does not see. Profile loading still works (it is parsing and public-key arithmetic).
- `GODEBUG=fips140=on` or a `GOFIPS140` build: works as usual; the module's self-tests and DRBG apply to what runs inside it, and `SystemHooks` gets its bytes from the module's DRBG through `crypto/rand`. `build-info` reports `fips140.Enabled()` and `fips140.Version()`.

Alternative considered: wrapping step 1 in `fips140.WithoutEnforcement`. Rejected: it would silently override an operator's explicit choice. A FIPS-approved subset (AES-CBC payloads, RSA-OAEP through `crypto/rsa` with `crypto/rand.Reader`, ML-KEM through `Encapsulate()`, no EAX, ChaCha20, X25519 nor Shamir) is possible but gives up the hook and parity, and wacryptolib cryptoconfs would have to be restricted to it; left to a later change if a customer needs it.

### D13. Secret hygiene and side channels, as far as Go allows

What the library does:
- secrets live in fixed-size arrays or in a `secretBuffer` that never grows in place (a growth allocates, copies, `clear()`s the old block and drops it), and are cleared as soon as each layer is done, then at `Finalize`/`Close`, on every error path (`defer`);
- Extended JSON serializations of symkeys and key structs, which contain base64 of secret bytes, are written into such buffers, through a branch-free arithmetic base64 encoder (the C and Rust encoders use a table lookup indexed by secret bits; this is a small improvement, not a parity issue since the output is identical);
- no secret in error messages or `String()` methods; `flightbox.Encryptor` has no exported field.

What Go does not allow, stated in the README:
- the internal states of `cipher.Block` (AES key schedule), `hmac`, `chacha20.Cipher`, `poly1305.MAC`, `ecdh.PrivateKey`, `mlkem` and `bigmod` values cannot be wiped from outside; they become garbage and are reused or released by the runtime, which does not zero memory on free;
- the compiler may copy values to the stack and registers, and stacks are moved on growth without wiping the old copy; `clear()` is not documented as immune to dead-store elimination, although the current compiler does not remove it on heap memory;
- with `GOEXPERIMENT=runtimesecret` on `linux/amd64` and `linux/arm64`, step 1 and `Finalize` run inside `secret.Do`, which erases the registers and stack used and, once unreachable, the heap allocations made inside (so the AES schedules and key wrapping temporaries created in step 1 are covered); a `runtimesecret` build tag selects this, other builds call the function directly. The experiment is not under the Go 1 compatibility promise; CI builds and tests that variant on `linux/amd64`. *Implementation note (2026-11-22): the build constraint is `goexperiment.runtimesecret`, which the toolchain sets itself under `GOEXPERIMENT=runtimesecret` (the package `runtime/secret` only exists then), rather than a custom tag that would have to be passed separately and could disagree with the experiment.*

Implementation note (2026-11-22), wiping checks: the white-box tests of task 5.7 need to see every secret the core creates. `internal/core` has a package variable `trackSecret`, a no-op by default, called with each payload and sub-symkey, each Shamir shard set and each secret buffer of a serialized key or shard as it is created; the tests replace it to collect them and check, after finalization and after every aborted creation (each random hook call failing in turn), that all were wiped. It is unexported and has no effect outside tests.

Timing: the AES of `crypto/aes` is constant-time only with hardware AES (the documentation names amd64 with AES-NI and s390x as examples; arm64 with the ARMv8 Crypto Extensions has an assembly path too, which the documentation does not state, unverified); on 32-bit ARM, MIPS, RISC-V and on arm64 cores without the extensions (the BCM2710A1 of the Raspberry Pi Zero 2 W and Pi 3 is believed to lack them, unverified), it uses lookup tables, exposed to cache-timing attacks by code running on the same machine. The README states it; the library does not replace AES. Everything else on secret data is constant-time (D3). *Implementation note (2026-11-22): the arm64 path is confirmed by the source of go1.27.4, `crypto/internal/fips140/aes/aes_asm.go` selecting the assembly when `cpu.ARM64HasAES` (also on amd64 with AES-NI, SSE4.1 and SSSE3, and on ppc64 and ppc64le); 386 has no assembly path at all, so it always uses the tables.*

### D14. Tests

- **Shared vectors**: the Go tests read the JSON files of `reimplementations/rust/test_vectors/` in place (backend conformance, primitives, writer outputs, WA-CBOR specification vectors, device profile samples), so the three implementations test against the same bytes, whose freshness the existing pytest check already guards. They are not copied into the Go tree.
- **Primitive conformance**: SP 800-38A AES-256 CBC and CTR (with the counter wrap-around vector), SP 800-38B CMAC, the EAX reference outputs, RFC 8439 (single and multi-update, empty), FIPS 180-4, RFC 4231, RFC 5869, RFC 7748, RFC 9180 A.2.1, the fixed-seed OAEP vector, the raw RSA values (4096 bits included), the ML-KEM-768 known answers and pycryptodome encapsulations, Shamir with injected coefficients and a test-only recombination.
- **Oracles** (D5): `rsa.DecryptOAEP(sha512)` on generated keys, with `rsa1024min` irrelevant at 2048 bits; `hpke.Open` for both KEMs; `chacha20poly1305` one-shot.
- **Core**: validation rules with the error kinds and locations of the profile samples, the §6.7 nesting in each format read back with a test-only reader, field-by-field checks of created cryptainers, chunking equivalence for 1 to 3 mixed layers, the failed and wrong states, metadata conversion and copying, the recorded draw sequence of the spec scenario, white-box wiping checks, `testing.AllocsPerRun` on `Write`, and 16 parallel encryptors under `go test -race`.
- **Fuzzing**: native `go test -fuzz` targets for the WA-CBOR decoder, the profile loader and the metadata converter, seeded with the WA-CBOR vectors and the profile samples; 60 s each in the script, longer runs by hand; a found input is committed under `testdata/fuzz/` and becomes a regression test automatically.
- **Static checks**: `gofmt -l` empty, `go vet ./...`, `govulncheck ./...` (installed by `go install golang.org/x/vuln/cmd/govulncheck@<pinned version>` in the script, not as a `tool` directive, which would add `x/vuln` to the module graph), the allowlist check of D4.
- **Platforms**: tests on `linux/amd64`, then `GOARCH=386 go test ./...` on the same machine (32-bit `int`, natively runnable on amd64 Linux); cross-builds of the tools for every pair of the spec with `CGO_ENABLED=0`; optionally `linux/arm` and `linux/arm64` test binaries under `qemu-user` when installed. The script compares the 386 and amd64 drivers' deterministic cryptainers with `cmp`, since the interop suite keeps one build per (implementation, backend).
- **Interoperability**: the existing suite, unchanged in its assertions (D15).

### D15. Host tools and the interop suite

`cmd/wa_flightbox_test_driver` and `cmd/wa_flightbox_encrypt_file_cli` implement the protocol of the C tools: same subcommands and arguments (`build-info`, `symmetric-encrypt`, `hpke-seal`, `ml-kem-encapsulate`, `cbor-decode`, `serialize`, `wrap-key`, `load-profile`, `encrypt-cryptainer` with `--seed` and `--time`), hex arguments or `@FILE`, one JSON object on stdout with lowercase hex and the C status names, exit codes 0, 1 and 2; the CLI's naming, `--force` replacement once complete, refusal of outputs that are inputs, payload-first write order and cleanup (and, since 2026-11-23, the output file handling of the fixed C tool, described in "Alignment with the pending C and Rust fixes" below). Arguments are parsed with `os.Args` by hand rather than `flag`, whose syntax and messages differ from the C tools'. The driver reimplements the C driver's splitmix64 generator and its clock incremented per call. `build-info` gives `"implementation": "go"`, `"backend": "GO_CRYPTO"`, both formats, and `"fips140_enabled"` and `"go_version"` as extra fields, which the suite ignores.

The suite needs no logic change: Go tool directories are listed in `WA_FLIGHTBOX_C_BUILD_DIR` beside C and Rust ones; the identity ("go", "GO_CRYPTO") makes the parity test compare Go with every other build; the allocator assertions are already C-only. Docstrings and the "not found" message of `c_flightbox_interop_support.py` are updated to name Go.

Implementation note (2026-11-22), task 6.3: the Go driver gave the same stdout, cryptainers and payloads as the Rust driver on 128 runs (`01_single_layer` and `05_mixable` of `2026_cbor_key_ciphertexts`, each exported from both serializations; each format; inline and offloaded; a 70 000-byte and an empty payload; one chunk and 1000-byte chunks; with and without metadata), and the `linux/386` driver the same bytes as the `linux/amd64` one on the same runs. The comparison with C was made afterwards on Windows, with C builds of both backends made by MSYS2 UCRT64 GCC 16.2 (Mbed TLS and wolfCrypt, their 20 unit tests passing): the interop suite given the two C builds, the Rust build and the Go build passed with 2318 tests and 16 skips (all Windows-only), its parity tests comparing Go with each of the three other builds. `tox -e c_flightbox` itself (sanitizers, fuzzers, Cortex-M builds) needs Linux with CMake and Clang, which the WSL of the implementation machine lacks; the `go-flightbox` CI job builds Go alone, and the interop suite's parity test compares Go with every build it is given.

### D16. Build, CI and supply chain

- `build_and_test_go.sh`: `gofmt`, `go vet`, the allowlist check, `go test ./...` and `-race`, `GOARCH=386` tests, the `runtimesecret` variant, fuzz smoke runs, cross-builds of the tools for every pair (sizes printed), the 386/amd64 parity `cmp`, `govulncheck`, then it writes the tool directory to `$WA_BUILD_ROOT/interop_build_dirs.txt`, appending the C and Rust tool directories that exist, as the Rust script does. It runs on Linux, WSL, macOS and Windows Git Bash (skipping `-race` without cgo, and `qemu`), skipping missing tools with a message unless `WA_REQUIRE_ALL_STEPS=1`.
- tox: a `go_flightbox` environment running the script, then the interop pytest with the listed directories, passing `GOROOT`, `GOPATH`, `GOCACHE`, `GOFLAGS`, `GOTOOLCHAIN` and `WA_FUZZ_SECONDS`.
- CI: a `go-flightbox` job on `ubuntu-latest` with `actions/setup-go` for each of the two supported Go releases, `gcc` for `-race` (cgo), and optionally `qemu-user-static`; it runs `tox -e go_flightbox` with `WA_REQUIRE_ALL_STEPS=1`. `GOTOOLCHAIN=local`, so that a `go.mod` change cannot silently download another toolchain.
- Supply chain: `go.sum` committed, `GOFLAGS=-mod=readonly`, `go mod verify` in the script; the allowlist names each module, its licence and why it is needed.
- **TinyGo is out of scope**: microcontrollers are served by the C and Rust libraries, and this design relies on `crypto/ecdh`, `crypto/mlkem/mlkemtest`, `crypto/fips140` and the race detector, whose TinyGo support was not evaluated.

### D17. Documentation and licence

- `reimplementations/go/README.md`: purpose and the D1 trade-off, layout, an API walkthrough compiled as a runnable `Example` test, the hook contract with the RNG warnings of the other READMEs (and the `crypto/rand.Read` crash behaviour), metadata types, limits, the FIPS behaviour of D12, the secret and timing limits of D13 per platform, the `mlkemtest` deviation of D9, dependencies and licences, building, cross-compiling and testing.
- Encryptor specification, section 10: a "Go profile" subsection after the Rust one, and a "Go choice" column in the notes' table (input, public keys, subset, `F`, Extended JSON bytes, nesting cap, metadata, randomness, UUID0 prefix, payload, errors, secrets), the subsection numbers being settled with any other pending reimplementation change; references to the notes' section number updated across the repository.
- `CHANGELOG` entry.
- Licence: the Go code is GPL-2.0-or-later with SPDX headers like the rest of the repository; the standard library, `x/crypto`, `x/sys` and `bigmod` are BSD-3-Clause, compatible, and their notices must accompany distributed binaries (the README lists them, and how to collect them).

## Risks / Trade-offs

- [A third full implementation to maintain, with no Go consumer in the repository] → The core mirrors the Rust one module by module and shares its vectors and interop suite, so a spec change is applied three times but tested once. The author accepted that cost for Go alone (D1).
- [`mlkemtest` used outside known-answer tests (D9)] → Confined to one function, documented, cryptographically equivalent with a CSPRNG hook; CIRCL is the drop-in fallback.
- [`filippo.io/bigmod` is v0.x, last released 2025-05-08, "API is NOT stable", single maintainer] → Pinned in `go.sum`, covered by `govulncheck`, used through one function; the standard library's internal `bigmod` (BSD-3-Clause) can be vendored in pure-Go form if it is abandoned.
- [Table-based AES on cores without AES instructions (D13)] → Documented per platform; the attack needs code running on the same device. Products on such cores that need more can use the Rust library, whose fixsliced AES is constant-time.
- [Secrets copied by the runtime beyond the library's reach (D13)] → Stated plainly; `runtime/secret` on linux/amd64 and arm64 reduces it; no stronger claim is made than Go permits.
- [A future Go release changes `ecdh` X25519 `NewPrivateKey` semantics or makes `mlkemtest` refuse more cases] → Both are covered by the parity and vector tests, run on the newest Go in CI, so a change shows as a failing test, not as silent non-determinism.
- [The RFC 8439 check before `x/crypto`'s own counter panic] → Tested at the boundary with a preset byte count (spec scenario).
- [`crypto/rand.Read` crashes instead of erroring] → Documented; callers needing to handle RNG failure pass their own hook.
- [The vectors live in the Rust tree, whose change is not archived] → The Go tests depend on files, not on Rust code; moving them to a neutral directory is an open question shared with the Rust change.
- [Go's `-race` needs cgo] → It runs in CI on Linux with `gcc`; the library itself never needs cgo.

## Review of 2026-11-23

An independent review of the Go module (commit `439e2c7`) confirmed the following findings with probe tests; each is fixed with a regression test.

1. **Shamir shard buffer size overflowing on 32-bit platforms** (`ShamirSplitSecretIntoShards`): `shardCount * paddedLength` wrapped (65537 shards of 65536 bytes gave 65536 bytes on 386), and the split panicked; it is reachable through an RSA layer, whose output grows with the metadata, before a shared-secret layer. The sum and the product are now checked (`common.CheckedAdd`, `common.CheckedMul`), giving the invalid-argument error, as Rust's `checked_mul`. The same pattern was removed elsewhere: the chunk count and the offsets of `RSAOAEPEncryptIntoChunks` (`RSAOAEPChunkCount`), the AES-CBC one-shot capacity and stream output check, `ChaCha20Poly1305Seal`, the scratch block size of the payload pipeline, and the unlimited inline buffer (out-of-memory error beyond the `int` range). Tests: `TestShamirRefusesShardsBeyondTheIntRange` (counts relative to `math.MaxInt`, run under `GOARCH=386` too), `TestRSAOAEPChunkCountDoesNotOverflow`, `TestCheckedArithmeticRefusesOverflowsAndNegativeOperands`.
2. **Nil and zero receivers panicked** (`flightbox.Encryptor`, `FinishedCryptainer`, `DeviceProfile`), so `defer encryptor.Close()` before the error check of `NewEncryptor` crashed. `Close` now returns nil on a nil or zero `Encryptor`, `Write`, `ReadFrom`, `Finalize` and `WriteTo` the wrong-state error, the accessors zero values, and `NewEncryptor` refuses a zero `DeviceProfile` with the invalid-argument error. Test: `TestNilAndZeroValuesDoNotPanic`.
3. **Shared sub-trees in native metadata** were expanded at each reference without bound (24 levels of `[]any{x, x}` took 3.5 s; 40 levels would never end). The conversion now counts the nodes it creates and stops beyond `MaxMetadataNodeCount` (2^20, exported by `flightbox`) with the out-of-memory error at the location reached: the kind Go already uses for a configured size bound (`MaxInlineCiphertextSize`), and the C status of an allocation failure, which metadata too large for the memory of a C build give; nesting-too-deep would misdescribe a wide and shallow tree. It is a Go-only bound: the C and Rust libraries take owned trees or bytes, and accept larger metadata while their memory lasts. Tests: `TestNativeMetadataNodeCountIsCapped`, `TestMetadataNodeCountIsCheckedBeforeAnyRandomDraw`.
4. **Quadratic map building in the WA-CBOR decoder**: each key was inserted at its sorted position, so 100k keys in descending order took 6.3 s (27 s for 200k). Entries are now appended in arrival order; keys in ascending order are checked against the last one, and from the first key out of order a set of the keys seen detects duplicates, still at their arrival and before their value is decoded; the map is sorted once when it closes, before the Extended JSON keyword check. Verdicts and their precedence are unchanged (the WA-CBOR vectors and the interop suite's differential tests give the same results). Tests: `TestMapsInAnyKeyOrderDecodeQuickly` (100k descending keys in well under a second), `TestMapKeysAreCheckedAndSortedInAnyOrder`.
5. **Read block partly wiped**: when encrypting a read failed, `ReadFrom` cleared only the bytes of that read, leaving plaintext of an earlier and longer read until `Close`. `fail()` now clears the whole read block, on every failure path. Test: `TestReadFromFailureClearsTheWholeReadBlock`.
6. **Decoder pre-allocation**: each array or map reserved its claimed count, checked against the remaining input, before reading its items, so 63 nested maps each claiming the rest of a 1 MiB input allocated 793 MB (756 times the input) before failing. Containers now reserve at most 64 entries (`maximumReservedContainerCapacity`) and grow as items are decoded. Test: `TestNestedClaimedCountsDoNotAmplifyAllocations` (less than the input size). Items actually decoded still cost a value node each, about 100 bytes for a one-byte integer.
7. **Typed nil metadata**: a nil `map[string]any` gave `cryptainer_metadata: {}`; it now means no metadata (`null`), as an untyped nil. Nested nil maps, slices and `[]byte` values stay empty containers, as documented. Tests: `TestTypedNilMetadataIsNoMetadata`, `TestNestedNilContainersAreEmpty`.
8. **Wipe test coverage**: the white-box test tracks symkeys, shards and secret buffers, not the Shamir coefficients nor the HPKE ephemeral scalars and shared secrets, which the spec scenario lists. These are local arrays and slices of `internal/primitives`, wiped by `defer`, while `trackSecret` lives in the core; tracking them would need a hook in the primitives that moves them to the heap in production builds. Left as is.

Left to the author, as they are shared with the other implementations:

- The quadratic map building of the C and Rust decoders (finding 4): the C decoder took 5.1 s and the Rust debug build 38 s on 1 MB of metadata with 100k descending keys, through their host tools.
- With `--force`, the host tool renames the payload file, then the cryptainer file: if the second rename fails, the old cryptainer is left beside the new payload. The Rust tool commits in the same order.

## Alignment with the pending C and Rust fixes, 2026-11-23

Five fix branches of the C and Rust encryptors answer the findings C-1 to C-18 and RS-1 to RS-22 of their code reviews: `fix/c-cli-file-handling`, `fix/c-core-library-robustness`, `fix/rust-backends-zeroization-and-build`, `fix/rust-core-decoder-robustness` and `fix/rust-host-tools-file-handling`. Each finding was checked against the Go module. Each fix made in Go has a test that fails before it and passes after; findings that already held in Go are pinned by a test where one was missing. The two items left to the author above are now addressed: the C and Rust decoders build maps in O(n log n) (C-7, RS-3), and the three host tools put the previous payload file back when the cryptainer cannot be replaced (C-1, RS-1).

Where the fixed C and Rust tools differ, the Go tool follows the C one, except for RS-6, which only Rust fixed. The interop suite of the fix branches runs its file handling tests on the three tools, and skips the C-only checks (permissions, read-only payload) for Rust and Go.

| Finding | Applies to Go | What was done |
|---|---|---|
| C-1, C-11, RS-1, RS-5, RS-20: forced replacement leaving an old cryptainer beside a new payload; `--bundle` ignoring a previous payload file | Yes | `commitOutputs` of the encrypt-file tool follows `wa_cli_commit_outputs`: with `--force`, read-only outputs are refused on Windows, the previous payload file is moved aside to `<payload>.old-NNN` (name reserved by exclusive creation), the new payload then the new cryptainer are renamed into place, and on failure the previous payload is put back; if that fails too, nothing is deleted and every file is listed. With `--bundle`, an existing `<cryptainer>.payload` is refused, or deleted with `--force`, and is checked against the inputs. Tests in `encrypt_file_cli_output_files_test.go`, with failures injected through the `replaceFile`, `moveFileAside`, `removeFile` and `syncDirectoryOfFile` variables. |
| C-10: outputs not synchronized before they are renamed or reported | Yes | `FileSink.Close` flushes, calls `File.Sync` and closes; on POSIX systems the directory is synchronized once the outputs are in place, also without `--force`, and a failure fails the run. On Windows the renamings go through `MoveFileEx` with `MOVEFILE_WRITE_THROUGH` (`golang.org/x/sys/windows`, now a direct dependency). |
| C-12: permissions of replaced outputs lost | Yes | On POSIX systems the temporary file takes the permission bits of the file it replaces (`permissionsOfReplacedFile`, then `Chmod`, so that the umask does not apply). The Rust tool does not keep them. |
| RS-6: payload file created before the encryptor | Yes | The payload file is opened once `NewEncryptor` succeeds, so refused metadata leaves no file. The C tool still opens it just before the encryptor. |
| C-6: file names outside the ANSI code page on Windows | Already held | Go uses the UTF-16 APIs of Windows, and gives an unpaired surrogate of the command line as WTF-8, which `utf8.ValidString` refuses with exit status 2. Pinned by `TestOutputNamesOutsideASCII` and `TestArgumentsThatAreNotValidUnicodeAreRefused`. |
| C-3: map keys put unescaped in error locations | Yes | `common.AppendEscapedLocationKey` writes every byte outside 0x21 to 0x7E, and `.`, `[`, `]` and backslash, as `\xNN`; used by the cryptoconf validation and the native metadata conversion. Tests `TestLocationKeysAreEscaped`, `TestUnknownCryptoconfKeyIsReportedEscaped`, and the "dotted key" case of the metadata tests. The Rust library does not escape these keys. |
| C-14: writers encoding the rest of a document after the sink failed | Yes | The Extended JSON and WA-CBOR writers stop walking the tree, and the base64 encoder stops, once the sink has failed. Tests `TestWritersStopWalkingTheTreeOnceTheSinkHasFailed` (it panicked before) and `TestBase64EncodingStopsOnceTheSinkHasFailed`. |
| C-17: empty shard list reported at the threshold | Yes | Reported at `key_shared_secret_shards`, whatever the threshold. Test `TestAnEmptyShardListIsReportedAtTheList`. The Rust library still reports the threshold. |
| RS-15: refused ML-KEM-768 encapsulation key given as a key constraint violation | Yes | `crypto/mlkem` refusing the key now gives the crypto backend failure, as the C and Rust backends; the profile loader still reports an unreduced key as a key constraint violation (`CheckMLKEM768PublicKey`). Test in `asymmetric_primitives_test.go`. |
| C-4: finished encryptor broken by a late chunk or a second finalization | Already held | Pinned by `TestAFinishedCryptainerStaysWritableAfterLateCalls`. |
| C-16: empty inputs given as NULL | Already held | Nil slices are empty ones. Pinned by `TestShamirSplitsANilSecretAsAnEmptyOne` and `TestNilChunksChangeNothingInTheStreams`. |
| RS-3: duplicate keys missed in some key orders, verdict precedence | Already held | The tests of the Rust fix are ported: `TestDuplicateKeysAreFoundInAnyKeyOrder`, `TestADuplicateKeyIsReportedBeforeTheFaultsThatFollowIt`. |
| RS-4: claimed container sizes reserved before decoding | Already held | Reservations are capped at 64 entries (finding 6 of the review above). |
| RS-9: profile limit beyond what the crypto backend computes | No | `NewLimits` refuses moduli above 8192 bits, and `crypto/internal/fips140/bigmod` computes any size. Pinned by `TestRSARawOperationComputesAtTheLargestAcceptedModulusSize` (8192-bit modulus against `math/big`). |
| C-18: closed maps of the profile loader checked by hand | Already held | Go uses one `checkAllowedKeys` for every closed map. |
| C-8: payload secrets kept until the encryptor is freed | Already held | Symkeys are wiped once the pipeline has started, and the pipeline on every outcome (design D13). |
| C-7: quadratic map building in the C decoder | Already done | Fixed in Go before (finding 4 of the review above). |
| C-9, RS-7, RS-8: nesting beyond a decoder limit, lower bound of key cipher nesting caps | No | Documents only: Go reports items nested beyond its limit as nesting too deep, and accepts caps from 1 to 64. |
| C-2: allocations of the crypto libraries outside the allocator hooks | No | Go has no allocator hooks. |
| C-5: payload sink pointer kept by the encryptor | No | The garbage collector keeps the sink alive. |
| C-13: driver command lines beyond the Windows limit | No | Interop test support only, shared by every implementation. |
| C-15, RS-11, RS-16, RS-17: MinGW headers, wolfCrypt call, UNC include paths, build script reruns | No | Specific to the C or Rust builds. |
| RS-2: build with the declared minimum toolchain | Checked | The Go analog is the `go 1.26.0` line of `go.mod`: the tests pass with Go 1.26.11. |
| RS-10: allocation failures | No | Go aborts on allocation failure; there is no error to report. |
| RS-12, RS-13, RS-14: secret temporaries left unwiped | Already held | Go works in place where it owns the buffers; design D13 lists what the standard library keeps and cannot be wiped. |
| RS-18, RS-21: documentation of the decoder and API | Already held | The Go documents state the same behaviour as the code. |
| RS-19: footprint probe diagnostics | No | The Go build script steps print their own diagnostics. |
| RS-22: duplicated code | No | Rust cleanups. |

Other differences between the three tools after these fixes: an argument that is not valid Unicode exits with status 2 in Go and Rust, and with status 1 in C ("cannot read the command line"); on Windows the C and Go tools refuse a read-only output with `--force`, where the Rust tool replaces a read-only payload file and warns that it cannot delete the previous one; the Rust tool neither keeps permissions nor synchronizes the directory.

## Migration Plan

Purely additive: a new directory, a tox environment, a CI job, documentation, and docstring updates in the interop support. Nothing changes for wacryptolib, the C library or the Rust library; rollback is a revert. Prerequisites: `add-rust-flightbox-encryptor` archived (its vectors and interop support are reused), and the section numbering of §10 agreed with the pending bindings changes.

## Open Questions

The answers below are assumptions recorded on 2026-11-22 by the implementer on the author's behalf (task 0.1), each taking the option this design recommends; they remain to be confirmed by the author.

- **`mlkemtest` in production (D9)**: acceptable as documented, or CIRCL instead? *Assumed 2026-11-22: acceptable, D9 kept; CIRCL stays the fallback if task 0.2 or the author refuses it.*
- **State of `add-rust-flightbox-encryptor`**: not archived (47 of 48 tasks done, `openspec list` on 2026-11-22), but its `test_vectors/` and its implementation-aware interop support are in their final form. *Assumed 2026-11-22: this change builds on them as they are; archiving the Rust change is not a prerequisite of the implementation.*
- **Section 10 numbering**: *Assumed 2026-11-22: the Go profile becomes §10.4 after the Rust profile (§10.3), and the notes for new reimplementations move to §10.5 with a "Go choice" column. The bindings changes (`add-java-swift-flightbox-bindings`, `add-typescript-flightbox-wasm-bindings`) add their own subsection later, on another branch.*
- **A host-oriented input**: an ordinary cryptoconf with PEM public keys or a keystore pool, which §10.5 allows and hosts may prefer to exporting a device profile. *Assumed 2026-11-22: a later change, so that the loader keeps the C and Rust verdicts the suite checks.*
- Whether to move the shared JSON vectors and the interop suite to a neutral `reimplementations/` directory now that three implementations use them (also open in the Rust change). *Assumed 2026-11-22: not in this change; the Go tests read the files in place.*
- Whether to add the architecture to the build identity of the interop suite, so that the parity test itself compares 32-bit and 64-bit Go builds, instead of the script's `cmp`. *Assumed 2026-11-22: no, the script's `cmp` is kept (the suite's assertions are unchanged).*
- Whether to publish the module (version tags `reimplementations/go/vX.Y.Z`, as Go requires for a module in a subdirectory). Nothing in this change depends on it. *Assumed 2026-11-22: not published by this change.*
