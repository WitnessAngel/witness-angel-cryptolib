# Flightbox Go encryptor

A Go library creating Witness Angel cryptainers on Linux hosts, gateways and single-board computers, interoperable
with wacryptolib: the cryptainers it writes are decrypted by wacryptolib, its trustees (local keyfactory,
authenticators, JSON-RPC servers) and the Authenticator app, unchanged. It is pure Go (no cgo): `go build` gives a
static binary for any `GOOS`/`GOARCH`.

Library version: `0.1.0` (the `flightbox.Version` constant, which a test compares with this line).

It implements steps 1 to 3 of the
[flightbox encryptor specification](../../../docs/flightbox_specifications/flightbox_encryptor_specification.md)
(its "Go profile" is described in §10.4 there), with the feature set of the [C library](../c-language/README.md)
and of the [Rust library](../rust/README.md). Its input is a **device profile**, a WA-CBOR document holding a
cryptoconf and the raw public keys of its trustees
([device profile specification](../../../docs/flightbox_specifications/flightbox_device_profile_specification.md)),
exported on a computer by `scripts/flightbox/export_device_profile.py`.

Supported:

- payload ciphers `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`, inline or offloaded, fed by chunks of any size;
- key cipher layers: asymmetric `RSA_OAEP`, `ECIES_X25519` and `ML_KEM_768`, symmetric `AES_CBC`, `AES_EAX` and
  `CHACHA20_POLY1305`, and Shamir shared secrets, nested up to a configurable depth (8 by default);
- trustees `local_keyfactory`, `authenticator` and `jsonrpc_api`, with keys found in the profile;
- cryptainers in relaxed Extended JSON or WA-CBOR, one format per cryptainer (for the cryptainer itself and for
  every structure encrypted into its key ciphertexts); both formats are always compiled;
- flightbox files ([format specification](../../../docs/specifications/flightbox_file_format.md)): a single file
  holding the cryptainer and its payload ciphertext, written as the payload is encrypted;
- metadata given as native Go values, built in Go or decoded from WA-CBOR.

Not supported, by design: signatures (signature confs are rejected with `ErrUnsupportedSignature`), payload
digests, cryptoconfs without a root `keychain_uid` (the device can't fetch keys), decryption, key generation, and
TinyGo (microcontrollers are served by the C and Rust libraries).

With the same random bytes and clock, a Go build, a Rust build and a C build write the same cryptainer, byte for
byte. The interoperability tests check it between every pair of builds they are given.

### Why a Go reimplementation

A Go program embedding the encryptor had four options:

| Option | For | Against |
|---|---|---|
| **This library** | A native Go API (metadata, errors, `io.Writer` streaming), memory-safe parsing, static binaries for every target without a C toolchain, crypto from the standard library | A third implementation to maintain beside C and Rust; one more module (`x/crypto`); AES not constant-time on cores without AES instructions (see [Secrets and timing](#secrets-and-timing)) |
| cgo over the C library | No new crypto code | A C cross-compiler and C library per target, no static binaries for free, the C parser in the Go process, wolfCrypt's GPL-3.0 |
| Spawning the Rust or C command-line tool | No new code | A process and files per recording, no Go API |
| CPython wacryptolib | The reference itself | A Python runtime on the device; not embeddable in Go |

Go is the only language to get a reimplementation; the other languages use bindings to the Rust or C library.

## Layout and naming

One module, `github.com/WitnessAngel/witness-angel-cryptolib/ports/reimplementations/go` (`go 1.26.0`). File names
follow those of the Rust tree, so that the three implementations can be read side by side. Only `flightbox` is a
supported API: the `internal/` packages can't be imported from outside the module.

| Package | Content |
|---|---|
| `flightbox` | The public API: `DeviceProfile`, `Encryptor`, `FinishedCryptainer`, options, limits, hooks, errors, `UUID`, `DocumentFormat`, the one-call and file helpers, the version and build information |
| `internal/common` | The error kinds, limits, hooks interface and document format, which every package needs (Go forbids import cycles); `flightbox` re-exports them as type aliases |
| `internal/core` | The flightbox algorithm (§6 to §9 of the specification), with no crypto code: device profile loading, cryptoconf validation with error locations, base generation, key cipher layers, payload pipeline, finalization |
| `internal/encoding` | The value tree, native metadata conversion, the WA-CBOR decoder of profiles, the Extended JSON and WA-CBOR writers, a constant-time base64 encoder, the secret byte buffer |
| `internal/primitives` | The only package doing crypto: AES-CBC with PKCS#7, CMAC, EAX, streamed ChaCha20-Poly1305, OAEP-SHA-512 and its chunking, raw RSA, HPKE seal with its two KEMs, Shamir over GF(2^128), UUID0, public key constraints |
| `internal/hosttools` | What the two commands and `flightbox.EncryptToFiles` share: the encryption of a reader into output files or into a flightbox file, file reading, exclusive and temporary output files, the renaming without replacement, file naming, argument parsing |
| `internal/testsupport` | The splitmix64 generator and the clock of the test drivers, and the loaders of the shared test vectors |
| `cmd/wa_flightbox_encrypt_file_cli` | Encrypts a file, with the arguments and outputs of the C and Rust tools |
| `cmd/wa_flightbox_test_driver` | The test driver of the interoperability tests, built with the `wa_test_driver` tag only |

The tests read the JSON vectors of [`../rust/test_vectors/`](../rust/test_vectors) in place, so the three
implementations are tested against the same bytes.

## API walkthrough

The `Example` function of [`flightbox/example_test.go`](flightbox/example_test.go) is this walkthrough, compiled and
checked by `go test`:

```go
profileBytes, err := os.ReadFile("device_profile.cbor")
// ...
profile, err := flightbox.LoadDeviceProfile(profileBytes, flightbox.DefaultEncryptorLimits()) // safe for concurrent use
// ...
metadata := map[string]any{"device_id": "fb-07", "sequence": int64(42)} // or nil
encryptor, err := flightbox.NewOffloadedEncryptor(profile, metadata, payloadFile, flightbox.EncryptorOptions{
	DocumentFormat: flightbox.FormatCBOR, // default: flightbox.FormatExtendedJSON
	Hooks:          nil,                  // nil: flightbox.SystemHooks{} (crypto/rand and the system clock)
}) // step 1: every random draw happens here; payloadFile is an io.Writer, here "rec.crypt.cbor.payload"
if err != nil {
	return err
}
defer encryptor.Close() // wipes the secrets if FinalizeCryptainer is not reached; harmless afterwards
if _, err := io.Copy(encryptor, recording); err != nil { // step 2: Write, or ReadFrom through io.Copy
	return err
}
finished, err := encryptor.FinalizeCryptainer() // end of step 2, and step 3
if err != nil {
	return err
}
_, err = finished.WriteTo(cryptainerFile) // "rec" + finished.CryptainerSuffix(), here "rec.crypt.cbor"
```

- `flightbox.NewInlineEncryptor(profile, metadata, options)` keeps the payload ciphertext inside the cryptainer
  instead; `NewOffloadedEncryptor` refuses a nil payload writer with `ErrInvalidArgument`.
  `encryptor.DocumentFormat()` and `encryptor.IsOffloaded()` tell which, in every state.
- The payload writer receives the ciphertext as it is produced. Name its file after the cryptainer's with
  `flightbox.OffloadedPayloadSuffix` (".payload") appended, as wacryptolib expects. Write it completely, then the
  cryptainer, which tells a reader that the recording is finished.
- `NormalizeCryptainerBasename`, `CryptainerFileName`, `FlightboxFileName` and `EncryptToFiles` convert the basename
  to Unicode NFC (CLI specification section 2.5) before removing its cryptainer suffix, as the encrypt-file tool and
  the file helpers of the bindings do; a basename that is not valid UTF-8 is used as given, and the directory of
  `EncryptToFiles` is used as given.
- `finished.Cryptainer()` returns a copy of the cryptainer as native values, and `WriteTo` can be called again;
  `finished.DocumentFormat()` and `finished.CryptainerSuffix()` (".crypt.json" or ".crypt.cbor", or ".flightbox"
  for a flightbox file) give its format.
- An `Encryptor` is used by one goroutine at a time; a `DeviceProfile` is immutable and shared by any number of
  encryptors.
- After a failed call, or after `FinalizeCryptainer` or `Close`, every call returns `ErrWrongState` and writes
  nothing. A nil `*Encryptor` (what the creation functions return with an error) and a zero `Encryptor` behave as
  closed ones: `Close` returns nil, so `defer encryptor.Close()` may come before the error check. A nil or zero
  `FinishedCryptainer` or `DeviceProfile` gives zero values, `ErrWrongState` from `WriteTo`, and
  `ErrInvalidArgument` from the creation functions.
- **Errors** are `*flightbox.Error` values carrying an `ErrorKind`, tested with `errors.Is`:
  `errors.Is(err, flightbox.ErrMissingPublicKey)`. `ErrorKind.StatusName()` gives the C name
  (`WA_STATUS_MISSING_PUBLIC_KEY`), and `ErrorKind.Error()` the description. The text of an error is
  `WA_STATUS_<NAME>: <description> (at <location>): <detail>`, as in the other implementations, the location and
  the detail (the error of the writer, the hook or the file) being present when there is one. Profile and metadata
  errors carry the `Location` of the fault, such as
  `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`. A location is printable ASCII without spaces, as in
  the C library: in a map key, the bytes other than printable ASCII characters, and the space, `.`, `[`, `]` and
  backslash characters, are written `\xNN` (two uppercase hexadecimal digits), so that the key `a.b` gives
  `a\x2Eb`; the keys of the profile grammar are written as they are. `Unwrap` gives the error of the writer or of
  the hook. Messages never contain secret bytes.
- **Panics**: none on any input. The library does not `recover()` at its boundary: a panic would be a bug.

### Flightbox files

`flightbox.NewFlightboxFileEncryptor(profile, metadata, destination, options)` writes a flightbox file
([format specification](../../../docs/specifications/flightbox_file_format.md), section 11.1) to a
`flightbox.FlightboxFileDestination`, an `io.Writer` that has `Sync() error`, such as an `*os.File`:

```go
file, err := os.OpenFile("rec.flightbox~", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // flightbox.TemporaryFileSuffix
// ...
encryptor, err := flightbox.NewFlightboxFileEncryptor(profile, metadata, file, flightbox.EncryptorOptions{})
// The label and the head are written, and file.Sync() called, before it returns
// ...
_, err = io.Copy(encryptor, recording) // one chunk item per Write (or per read of ReadFrom), no Sync
// ...
_, err = encryptor.FinalizeCryptainer() // the last chunk item, the tail, then file.Sync()
// ...
// close the file, rename it to "rec.flightbox" (flightbox.FlightboxFileSuffix), synchronize the directory
```

- The documents of the file are WA-CBOR, as its key ciphertexts: `options.DocumentFormat` must be `FormatCBOR`, or
  the zero value `FormatExtendedJSON`, which Go cannot tell from an unset format, and which gives WA-CBOR too; any
  other value is `ErrInvalidArgument`. The encryptor reports `FormatCBOR` and `IsOffloaded()` (its documents carry
  the offloaded marker), and `IsFlightboxFile()`; its finished cryptainer has `.flightbox` as `CryptainerSuffix()`,
  and `WriteTo` writes the tail, which equals the cryptainer of an offloaded WA-CBOR encryptor of the same random
  draws, whose payload file holds the chunks.
- The library calls `Sync` twice: after the head, in the creation, and after the tail, in `FinalizeCryptainer`.
  Everything in between is left to the destination: an `*os.File` hands each write to the operating system; a
  buffered destination should flush after each chunk call, and may sync more often.
- Each `Write` of a non-empty ciphertext writes one chunk item, of 1 to 9 header bytes before its content: tiny
  writes inflate the file, so buffer the payload when it comes in small packets (a network stream). `ReadFrom`
  writes one chunk item per read that returns bytes, its reads being of `PayloadProcessingSliceSize` bytes at most.
- A head or a tail above 16 MiB (`MaximumFlightboxDocumentSize` in the specification), such as one carrying huge
  metadata, is refused with `ErrInvalidProfile` before anything is written. A failing write or `Sync`, or a short
  write, is `ErrSinkWriteFailure` (wrapping the error of the destination), and leaves the encryptor failed: nothing
  more is written. `Close` writes nothing either, so a file closed before `FinalizeCryptainer` has no tail; wacryptolib
  reads it as an unfinished recording, under its `~` name.
- The file is the caller's: the library creates, renames and deletes nothing. `EncryptToFiles` with
  `FlightboxFileLayout` does all of it, as the encrypt-file tool does with `--format flightbox`.

### Helpers

The [`Example` functions](flightbox/example_test.go) show them too:

- `flightbox.EncryptPayloadInOneCall(profile, metadata, payload, options)` returns the document of an inline
  cryptainer for a payload already in memory: the bytes of `NewInlineEncryptor`, one `Write`, `FinalizeCryptainer`
  and `WriteTo`.
- `flightbox.EncryptToFiles(profile, metadata, source, directory, basename, layout, options)` encrypts an
  `io.Reader` into files of `directory`, with a `flightbox.CryptainerLayout`: `InlineLayout` writes the file
  `CryptainerFileName(basename, format)`; `OffloadedLayout` writes it and its payload file, the same name with
  ".payload" appended; `FlightboxFileLayout` writes the flightbox file `FlightboxFileName(basename)`. It returns
  their paths in an `EncryptedFiles`. It never overwrites a file: an existing output (for a flightbox file, its
  `~` temporary file too) is refused before anything is created, with an error matching `fs.ErrExist` (and
  `ErrSinkWriteFailure`), and the files are created exclusively. The payload file is created once the encryptor
  exists and written first, the cryptainer file last, each one flushed to its storage device, then the directory
  is synchronized (POSIX systems). A flightbox file is written under its name followed by `~`, created at the first
  write of the encryptor, flushed to its storage device after the head and after the tail, then renamed to its name
  without replacing a file that another process created meanwhile (`renameat2()` with `RENAME_NOREPLACE` on Linux,
  `renamex_np()` with `RENAME_EXCL` on Apple systems, `MoveFileExW()` without `MOVEFILE_REPLACE_EXISTING` on
  Windows, `link()` then `unlink()` elsewhere and as a fallback; on a file system without hard links, a check then a
  rename, which leaves a race), and the directory is synchronized. On any failure, the files it created are deleted,
  `~` included. A basename that is not a plain file name gives `ErrInvalidArgument` at the location `basename`;
  the errors of the source are returned as they are.
- `flightbox.NormalizeCryptainerBasename(name)` removes one trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or
  `.flightbox`, in any ASCII case (`Clip.CRYPT.JSON` gives `Clip`), and `flightbox.CryptainerFileName(basename,
  format)` normalizes then appends the suffix of the format (`CryptainerFileName("Clip", flightbox.FormatCBOR)`
  gives `Clip.crypt.cbor`); `flightbox.FlightboxFileName(basename)` normalizes then appends `.flightbox`.
- `flightbox.Version` is the library version, and `flightbox.GetBuildInformation()` returns a `BuildInformation`
  whose JSON keys are those of every implementation, `implementation` ("go"), `version`, `backend` ("GO_CRYPTO"),
  `document_formats` (`["json", "cbor"]`) and `test_support` (false), followed by `fips140_enabled`,
  `fips140_version` and `go_version`. The test driver's `build-info` prints them.

### Metadata

The metadata argument of `NewInlineEncryptor`, `NewOffloadedEncryptor`, `NewFlightboxFileEncryptor` and the
helpers is `nil` or a `map[string]any` (any other value gives `ErrInvalidProfile`) whose values are:

- `nil`, `bool`;
- any signed or unsigned integer type, within the signed 64-bit range;
- `string` (valid UTF-8), `[]byte` (copied);
- `flightbox.UUID` (`[16]byte`, written `{"$uuid": ...}` in Extended JSON and with tag 37 in WA-CBOR);
- `[]any` and `map[string]any` of these.

Anything else (floats, `time.Time`, structs, other map or slice types) gives `ErrUnsupportedType` with its
location; a single-key map whose key is one of the eight Extended JSON keywords of section 5.4 of the encryptor
specification (`$binary`, `$uuid`, `$date`, `$numberInt`, `$numberLong`, `$numberDouble`, `$numberDecimal`,
`$undefined`), at any depth, gives `ErrInvalidProfile` with its location, other keys starting with `$`, and maps of
several keys, being accepted; nesting deeper than the CBOR limit, a cyclic map included, gives
`ErrNestingTooDeep`. The metadata are copied at creation. `flightbox.DecodeMetadataFromCBOR(data, limits)` decodes
a WA-CBOR map into such a value.

- `nil` and a nil `map[string]any` both mean no metadata (`"cryptainer_metadata": null`); nested nil maps, slices
  and `[]byte` values are empty containers (`{}`, `[]` and an empty byte string).
- A map or slice referenced several times is copied at each reference, so that the cryptainer holds a tree. The
  metadata may have at most `flightbox.MaxMetadataNodeCount` (2^20) nodes, scalars, arrays and maps alike, counted
  at each reference; beyond, the creation functions fail with `ErrOutOfMemory` at the location reached. A few shared
  slices can stand for an astronomical tree (a slice holding twice the same slice, nested 40 times, is 2^40
  nodes): the count keeps the copy linear in its result.

## Platform hooks

The library has no global mutable state and reaches randomness and time only through the `PlatformHooks` of each
encryptor, and only inside `NewInlineEncryptor`, `NewOffloadedEncryptor` and `NewFlightboxFileEncryptor`:

```go
type PlatformHooks interface {
	FillRandom(p []byte) error
	UnixTimeInTenThousandthsOfSecond() (uint64, bool)
}
```

- **`SystemHooks`**, the default, uses `crypto/rand.Read` and `time.Now`. `crypto/rand.Read` never returns an
  error: if the operating system's generator fails, the Go runtime **terminates the program**, irrecoverably.
  `SystemHooks` therefore never reports a randomness failure. A program that must survive such a failure passes
  hooks of its own.
- **`FillRandom`**: MUST be a cryptographically secure generator; a predictable one makes every cryptainer
  decryptable by anyone. Every secret comes from it: symmetric keys, IVs and nonces, Shamir coefficients, HPKE
  ephemeral keys, ML-KEM encapsulation randomness, OAEP seeds and the random bits of UUIDs; the library calls no
  generator of its own. An error aborts the operation (`ErrRandomnessFailure`, wrapping it); there is no
  fallback. The library can't check the entropy of its input: it only refuses, with `ErrRandomnessFailure`, a draw
  of 16 bytes or more that comes back all zero, as from a hook returning nil without writing (a working generator
  does so with a probability of 2^-128). So wire it carefully, and check once on the target that two draws differ
  (§5 of the
  [embedded crypto libraries audit](../../../docs/audits/embedded_crypto_libraries_for_flightbox.md)):
  - on Linux, `crypto/rand` reads `getrandom(2)`, which blocks until the kernel pool is initialized; on a board
    without a hardware RNG driver (`/dev/hwrng`), check that the kernel has another entropy source, especially
    for recordings made right after boot;
  - a DRBG must be seeded from a hardware or kernel source, never from a seedable PRNG (§3.1 of the
    specification), and `math/rand` is never acceptable.
- **`UnixTimeInTenThousandthsOfSecond`**: the time prefix of UUID0s. Returning `false` gives zero prefixes, which
  only loses their ordering.

## Limits and memory

Limits are given when a profile is loaded, and also apply to the metadata of its cryptainers:

| Value | Default | Meaning |
|---|---|---|
| `MaxKeyCipherNestingDepth` | 8 (1 to 64) | Nesting levels of key cipher layers |
| `MaxCBORNestingDepth` | 64 (8 to 64) | Nesting of CBOR arrays and maps in profiles and metadata (metadata get one level less) |
| `MaxRSAModulusBits` | 4096 (2048 to 8192, multiple of 8) | Largest RSA trustee key |

`flightbox.NewEncryptorLimits(...)` checks the ranges; the zero `EncryptorLimits` value means the defaults, which
`flightbox.DefaultEncryptorLimits()` returns. In `EncryptorOptions`:

| Value | Default | Meaning |
|---|---|---|
| `PayloadProcessingSliceSize` | 4096 (a multiple of 16, at most 2^30) | Written bytes are processed in slices of this size, through preallocated buffers: steady-state `Write` calls allocate nothing, and offloaded memory use doesn't depend on the payload size nor on the write sizes |
| `MaxInlineCiphertextSize` | 0 (no limit) | Largest inline payload ciphertext; beyond it, `Write` fails with `ErrOutOfMemory` |

Go can't recover from an allocation failure: the runtime aborts the program. Inline cryptainers keep the whole
ciphertext in memory, so use offloaded payloads beyond a few megabytes, or set `MaxInlineCiphertextSize`.

## FIPS 140-3 mode

Of the algorithms a cryptainer needs, only AES, SHA-2, HMAC, HKDF and ML-KEM run inside the Go Cryptographic
Module, ML-KEM through a derandomized entry point that the module refuses in FIPS-only mode; X25519 is in the
module's code but not approved; ChaCha20, Poly1305, EAX, CMAC, the OAEP padding, the raw RSA operation and Shamir
are outside it. A cryptainer can therefore never be a FIPS-approved product, and the library claims nothing.

- `GODEBUG=fips140=only`: the creation functions fail with `ErrUnsupportedFeature`, before any random draw. Profiles
  still load.
- `GODEBUG=fips140=on`, or a `GOFIPS140` build: everything works as usual; the module's self-tests apply to what
  runs inside it, and `SystemHooks` gets its bytes from the module's DRBG. The test driver's `build-info` reports
  `fips140_enabled` and `fips140_version`.

## Secrets and timing

What the library does:

- secrets (keys, shards, plaintext buffers, serialized key structs) live in fixed-size arrays or in buffers that
  never grow in place (a growth allocates, copies, clears the old block and drops it); they are cleared as soon
  as each layer is done, at `FinalizeCryptainer` or `Close`, and on every error path;
- the Extended JSON serializations of keys use a branch-free base64 encoder;
- no secret in error messages, and no exported field in `Encryptor`.

What Go does not allow:

- the internal states of `crypto/aes` (the key schedule), `crypto/hmac`, `x/crypto/chacha20`, `poly1305`,
  `crypto/ecdh`, `crypto/mlkem` and `bigmod` values can't be wiped from outside: they become garbage, and the
  runtime does not zero memory it frees or reuses;
- the compiler may copy values to the stack and to registers, and stacks are moved when they grow without wiping
  the old copy; `clear()` is not documented as immune to dead-store elimination (the current compiler keeps it on
  heap memory).

With `GOEXPERIMENT=runtimesecret`, on `linux/amd64` and `linux/arm64` only, step 1 and `FinalizeCryptainer` run inside
`runtime/secret.Do`, which erases the registers and stack they used and, once unreachable, the heap allocations
made inside (the AES key schedules and the key wrapping temporaries of step 1 included). Builds under that
experiment select it automatically (build constraint `goexperiment.runtimesecret`); other builds call the same
functions directly. The experiment is not covered by the Go 1 compatibility promise.

```sh
GOEXPERIMENT=runtimesecret CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o build/linux_arm64_secret/ ./cmd/...
```

Timing, per platform:

| Platform | AES of `crypto/aes` |
|---|---|
| amd64 with AES-NI, s390x | hardware instructions, constant-time (stated by the Go documentation) |
| arm64 with the ARMv8 Crypto Extensions, ppc64 and ppc64le | hardware instructions too (selected at run time in `crypto/internal/fips140/aes/aes_asm.go` of Go 1.27.4), though the documentation does not state it |
| amd64 without AES-NI, arm64 without the extensions (the Cortex-A53 of the Raspberry Pi Zero 2 W and Pi 3 is believed to lack them, unverified), 386, 32-bit ARM, MIPS, RISC-V | lookup tables, exposed to cache-timing attacks by code running on the same machine |

The library does not replace AES on those cores; products that need more can use the Rust library, whose AES is
constant-time everywhere. Everything else applied to secret data is constant-time: ChaCha20 and Poly1305, X25519,
ML-KEM, the raw RSA operation (`filippo.io/bigmod`, constant-time in the OAEP block and in the exponent), OAEP
encoding, Shamir multiplications (branch-free, which the compiler does not guarantee) and base64. Public-key
checks at load time are variable-time, on public data.

### ML-KEM encapsulation through `crypto/mlkem/mlkemtest`

`crypto/mlkem` has no encapsulation taking caller-given randomness, which the hook requires. The library therefore
calls `mlkemtest.Encapsulate768(key, 32 bytes from FillRandom)`, which is `ML-KEM.Encaps_internal` of FIPS 203,
what `ML-KEM.Encaps` runs after drawing those 32 bytes itself. With a secure hook, it is cryptographically
equivalent to `EncapsulationKey768.Encapsulate()`. Its documentation says it "must only be used for known-answer
tests", which this use contradicts in letter; it is in the standard library, under the Go 1 compatibility
promise, and its only restriction, the refusal in FIPS-only mode, is handled up front (see above). The call is
confined to one function of `internal/primitives/hpke_kem_ml_kem_768.go`. If it ever becomes unusable, the ML-KEM
of `cloudflare/circl` is the fallback.

## Dependencies and licences

Minimum Go 1.26 (for `mlkemtest` and `crypto/fips140`); 1.26 and 1.27 are tested. Beyond the standard library,
the build graph may only contain the modules of [`dependency_allowlist.txt`](dependency_allowlist.txt), which
`check_dependency_allowlist.sh` enforces:

| Module | Version | Licence | Use |
|---|---|---|---|
| `golang.org/x/crypto` | v0.59.0 | BSD-3-Clause | `chacha20` and `poly1305`, composed into a streamed ChaCha20-Poly1305 (the standard library does not export one) |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | CPU feature detection, pulled by `x/crypto`; `windows.MoveFileEx` for the write-through renaming of the encrypt-file tool on Windows; `unix.Renameat2` (Linux) and `unix.RenamexNp` (Apple systems), and `windows.MoveFileEx`, for the renaming of flightbox files without replacement |
| `filippo.io/bigmod` | v0.1.0 | BSD-3-Clause | Constant-time modular exponentiation for the raw RSA operation, a re-export of the standard library's internal `bigmod` |
| `golang.org/x/text` | v0.45.0 | BSD-3-Clause | `unicode/norm`, for the Unicode NFC of the file names of the `flightbox` file helpers and of the encrypt-file tool |

`go.sum` is committed; build with `GOFLAGS=-mod=readonly` and `GOTOOLCHAIN=local`.

The Go tree is GPL-2.0-or-later, like the rest of wacryptolib. The Go standard library and the four modules are
BSD-3-Clause, compatible; their copyright notices and licence texts must accompany distributed binaries.
`go version -m BINARY` lists the modules compiled into a binary; their licence files are found with:

```sh
cd ports/reimplementations/go
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/... |
    sort -u | while read -r module dir; do echo "$module: $dir/LICENSE"; done
echo "Go standard library: $(go env GOROOT)/LICENSE"
```

## Differences from the C and Rust libraries

Same input, same cryptainers, same validation rules and error names. What differs:

- Limits are run-time values, as in Rust, and both document formats are always compiled.
- `ErrOutOfMemory` only comes from `MaxInlineCiphertextSize` and from metadata of more than
  `MaxMetadataNodeCount` nodes (see above); memory comes from the Go runtime. The C and Rust libraries have no
  node count: they accept larger metadata as long as their memory lasts.
- The lifecycle is checked at run time (`ErrWrongState`), not at compile time as in Rust.
- A flightbox file encryptor accepts the zero `DocumentFormat`, `FormatExtendedJSON`, as the default (Go has no
  "build default" format value), where C and Rust refuse an explicit Extended JSON with an invalid-argument error;
  both give WA-CBOR documents. Its destination is a named interface, `FlightboxFileDestination`, rather than the
  sinks with a `commit` of C and Rust.
- `GODEBUG=fips140=only` refuses cryptainer creation (`ErrUnsupportedFeature`).
- Sealing directly to an all-zero X25519 public key gives `WA_STATUS_KEY_CONSTRAINT_VIOLATION`, as in Rust, where
  the C library with Mbed TLS gives `WA_STATUS_CRYPTO_BACKEND_FAILURE`. Profiles cannot carry such keys.
- The test driver does not report allocator statistics (`peak_allocated_bytes` and the like), which only the C
  allocator hooks can measure; `build-info` reports `"implementation": "go"`, `"version"`, `"backend": "GO_CRYPTO"`,
  `"document_formats"` and `"test_support"`, and the extra fields `fips140_enabled`, `fips140_version` and
  `go_version`.
- The host tools take their arguments as UTF-8 strings: an argument that is not valid UTF-8 is a usage error
  (exit status 2), also on Windows for an unpaired surrogate, which Go gives in WTF-8. The Rust tool does the
  same; the C tool exits with status 1 ("cannot read the command line").
- With `--force`, the encrypt-file tool refuses a read-only cryptainer or payload file on Windows, as the C and
  Rust tools do. The three tools keep the permission bits of replaced outputs and synchronize the directory on
  POSIX systems. The Go and Rust tools create the payload file once the encryptor exists; the C tool
  creates it just before.

## Building and testing

Requirements: Go 1.26 or later, nothing else. The race detector needs cgo and a C compiler.

```sh
cd ports/reimplementations/go
gofmt -l . && go vet -tags wa_test_driver ./...
go test ./...                       # the example above included
GOARCH=386 go test ./...            # 32-bit int, on amd64 Linux or Windows
go build -tags wa_test_driver -o build/host/ ./cmd/...   # the two host tools
```

The test driver encrypts with a predictable generator by default (CLI specification section 4.5), so it is only built
with the `wa_test_driver` tag: without it, `go build ./cmd/...` and `go install ./cmd/...` give the CLI alone.

Cross-compiling needs no C toolchain:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o build/linux_arm64/ ./cmd/...
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -o build/linux_arm/ ./cmd/...
```

Host CLI (encrypts a file with the operating system's randomness):

```sh
build/host/wa_flightbox_encrypt_file_cli -p device_profile.cbor --format cbor recording.bin
# -> recording.bin.crypt.cbor and recording.bin.crypt.cbor.payload
```

With `--format flightbox` (in any letter case), it writes `recording.bin.flightbox` alone, through
`recording.bin.flightbox~` (section 3 of the
[command-line specification](../../../docs/flightbox_specifications/flightbox_cli_specification.md)):

```sh
build/host/wa_flightbox_encrypt_file_cli -p device_profile.cbor --format flightbox recording.bin
# -> recording.bin.flightbox
```

- Both names are outputs: without `--force`, an existing flightbox file, then an existing `~` file, are refused.
  With `--force`, a leftover `~` file is deleted (a symbolic link itself, not its target) at the first write of the
  library, so that a creation refused by the library neither creates nor deletes a file; a read-only one is refused
  on Windows, with `Error: cannot replace <path>~ (read-only file)`.
- The `~` file is created exclusively, flushed to its storage device at the two commits the library asks for, and
  handed to the operating system after each chunk. Once closed, it is renamed without replacing a flightbox file
  that appeared during the run (as `EncryptToFiles` does), or, with `--force`, over the existing one, whose
  permission bits it gets on POSIX systems (a read-only one is refused on Windows). The directory is then
  synchronized; a failure there keeps the file. On any other failure, the `~` file is deleted.
- `--bundle` has no effect, and a `<flightbox file>.payload` next to it is neither refused nor deleted.

For the other formats, it handles its output files as the C tool of the same name does:

- The last component of the output basename (`-o`, or the input path) is converted to Unicode NFC before the
  suffixes are handled; directories and the paths of the inputs are used as given.
- Existing outputs are refused without `--force`, and an output that is one of the input files always is. With
  `--bundle`, an existing `<cryptainer file>.payload`, which would pass for the payload of the new cryptainer, is
  refused as well, and deleted with `--force`.
- The outputs are always written to `<output>.tmp-NNN` files, created exclusively, and renamed to their final paths
  at the end, so that an interrupted run leaves only such files, never a partial output. Without `--force`, the
  renamings replace nothing: an output that appeared during the run is kept, and the run fails with
  `Error: <path> already exists (use --force to overwrite it)`.
- The payload file is created once the encryptor exists, so that a profile or metadata refused at creation leaves no
  file. It is written first and the cryptainer last; the files created are deleted on failure.
- Each output is flushed to its storage device before it is renamed or reported, and on POSIX systems the directory
  is synchronized once the outputs are in place (on Windows renamings are written through instead); a directory
  that cannot be opened for lack of permission, such as a write-only drop-box directory, has nothing to synchronize.
- With `--force`, the `<output>.tmp-NNN` files keep the permission bits of the files they replace on POSIX
  systems. The previous payload file is moved aside to `<payload>.old-NNN`, put back if
  the cryptainer cannot be replaced, and deleted once both outputs are in place. If it cannot be put back, nothing
  is deleted and the previous and new files are listed. Read-only outputs are refused on Windows before anything is
  moved.

Fuzzing, beyond the smoke runs of the script (a failing input is saved under `testdata/fuzz/` of the package,
where it becomes a regression test):

```sh
go test -run '^$' -fuzz '^FuzzWACBORSubprofileDecoder$' -fuzztime 10m -parallel 4 ./internal/encoding
go test -run '^$' -fuzz '^FuzzNativeMetadataConversion$' -fuzztime 10m -parallel 4 ./internal/encoding
go test -run '^$' -fuzz '^FuzzDeviceProfileLoader$' -fuzztime 10m -parallel 4 ./internal/core
```

The whole matrix, on Linux or WSL (macOS and Windows Git Bash run fewer steps): `build_and_test_go.sh` (gofmt, vet,
the allowlist, `go mod verify`, `scripts/flightbox/check_retired_api_names.py --tree go` (which fails if a name
that the unified encryptor API replaced comes back in `flightbox`); tests with `-race`, `GOARCH=386`,
`GOEXPERIMENT=runtimesecret` and, when installed, `linux/arm` and `linux/arm64` under qemu-user; fuzz smoke runs;
cross-builds with their sizes; the cryptainers of the 386 and amd64 drivers compared byte for byte; `govulncheck` at
a pinned version), then the interoperability
tests against wacryptolib, which live in the C tree and drive any mix of C, Rust and Go builds:

```sh
tox -e go_flightbox
# or, by hand, from the repository root:
WA_FLIGHTBOX_C_BUILD_DIR=ports/reimplementations/go/build/host pytest ports/reimplementations/c-language/tests/interop
```

`WA_FLIGHTBOX_C_BUILD_DIR` lists tool directories separated by `:` (`;` on Windows). The script skips, with a
message, the steps whose tool or platform is missing, unless `WA_REQUIRE_ALL_STEPS=1`. When the builds of
`tox -e rust_flightbox` or `tox -e c_flightbox` exist, they join the interoperability run, which then compares
the Go outputs with theirs.

On macOS 27.3 arm64 (Apple M1, 2026-12-28), with Go 1.27.5 (`GOTOOLCHAIN=local`) and Apple clang 21.0.0 for the
race detector, `tox -e go_flightbox` passes: gofmt, vet, the allowlist, `go mod verify`, the retired API names
check, the tests with and without `-race`, 10 s of fuzzing per target, the cross-builds and `govulncheck`, then the
interoperability tests with the Rust (RustCrypto and wolfCrypt) and C (Mbed TLS and wolfCrypt) builds (3417
passed, 94 skipped), in 714 s. Five steps are skipped there, as on any macOS host: the `GOARCH=386` tests and the
386/amd64 comparison (amd64 Linux or Windows hosts only), the `runtimesecret` variant (linux/amd64 and linux/arm64
only), and the linux/arm and linux/arm64 tests under qemu-user (Linux hosts only).

Tests:

- **Primitives**: published vectors (SP 800-38A with the counter wrap-around, SP 800-38B, the EAX references,
  RFC 8439, FIPS 180-4, RFC 4231, RFC 5869, RFC 7748, RFC 9180, a fixed-seed OAEP vector, 4096-bit raw RSA values,
  ML-KEM-768 known answers and pycryptodome encapsulations), and the standard library as an oracle:
  `rsa.DecryptOAEP` opens the OAEP chunks, `crypto/hpke` opens the seals of both KEMs, `chacha20poly1305` matches
  the streamed cipher.
- **Core**: codecs against bytes generated by wacryptolib, the decoder against every vector of the WA-CBOR
  specification, validation rules with their error locations on the device profile samples, chunking
  equivalence, the failed and wrong states, metadata conversion, the draw sequence of the specification, wiping of
  every secret after success and after each failed draw, allocation-free writes, and parallel encryptors under the
  race detector.
- **Interoperability**: every cryptainer is loaded, checked and decrypted by wacryptolib; rejections are compared
  with wacryptolib's; builds are compared with each other.
- **Fuzzing**: the WA-CBOR decoder, the metadata converter and the profile loader.
