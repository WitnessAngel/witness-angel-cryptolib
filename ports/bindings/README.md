# Bindings over the Rust flightbox library

Apart from Python (wacryptolib), C, Rust and Go, languages create cryptainers through a binding to the Rust library
of `ports/reimplementations/rust/`, rather than through their own copy of the algorithm. Each binding wraps the
library's public API unchanged and is tested against the same shared fixtures, so that every binding produces the
bytes of the Rust library and its outputs are decrypted by wacryptolib. [`ports/README.md`](../README.md) lists every
port, reimplementations and bindings.

| Binding | Directory | Mechanism | Status |
|---|---|---|---|
| TypeScript (browsers, Node.js, Deno, Bun) | [`typescript/`](typescript/README.md) | the Rust library compiled to WebAssembly (`wasm32-unknown-unknown`, `wasm-bindgen`) | implemented (OpenSpec change `add-typescript-flightbox-wasm-bindings`, archived as `openspec/changes/archive/2026-12-10-add-typescript-flightbox-wasm-bindings`; main specs `rust-flightbox-wasm` and `typescript-flightbox-bindings`) |
| Java and Kotlin (Android, desktop and server JVMs) | [`java/`](java/README.md), over [`native_rust_ffi/`](#the-native-layer-of-the-java-and-swift-bindings) | a Java wrapper over the JNI edge of a native library over the Rust library, packaged as an Android archive and a JAR with desktop natives | built and tested on Windows x86_64 and Linux x86_64 (WSL), on Android emulators (API 24, API 36 with 16 KB pages) on one arm64 phone (Fairphone FP3, Android 13) on macOS 27.3 arm64 (`tox -e java_flightbox`, JDK 11 and 25, 2026-12-23), and on linux-aarch64 under emulation (qemu in Docker, 2026-12-24) (OpenSpec change `add-java-swift-flightbox-bindings`) |
| Swift (iOS, macOS) | [`swift/`](swift/README.md), over [`native_rust_ffi/`](#the-native-layer-of-the-java-and-swift-bindings) | a Swift layer over the C ABI of `native_rust_ffi/`, packaged as an XCFramework and a Swift package | built and tested on Linux, on macOS 27.3 (arm64), on an iOS 26.5 simulator and on a physical iPhone (iPhone SE 2nd generation, iOS 26.6.1, 2026-12-23), and linked for arm64 iOS devices (OpenSpec change `add-java-swift-flightbox-bindings`) |

The encryptor specification describes each binding in its subsection "Bindings over the Rust library"
(`docs/flightbox_specifications/flightbox_encryptor_specification.md`).

## Conventions

Every binding follows these rules, so that they can be compared and tested in the same way:

- **One vocabulary.** The bindings name each operation as the C, Rust and Go libraries do, in the casing of their
  language: `createInline`, `createOffloaded` and `createFlightboxFile` (Swift: `init(inline:)`,
  `init(offloaded:)` and `init(flightboxFile:)`), the metadata as a `CryptainerMetadata` argument right after the
  profile, `encryptChunk` (Swift: `encrypt(chunk:)`), `finalizeCryptainer()`, which gives a finished cryptainer with
  its `document`, `documentFormat` and `cryptainerSuffix`, the getters `isOffloaded` and `isFlightboxFile`,
  `encryptPayloadInOneCall`, the limits `EncryptorLimits`, the file helpers `encryptToFiles` (with a
  `CryptainerLayout`: inline, offloaded or flightbox file), `normalizeCryptainerBasename`, `cryptainerFileName` and
  `flightboxFileName`, the suffix constants `FLIGHTBOX_FILE_SUFFIX` (`.flightbox`) and `TEMPORARY_FILE_SUFFIX` (`~`)
  (Swift: `flightboxFileSuffix` and `temporaryFileSuffix`), and the version and build information. The table of
  section 10.7 of the encryptor specification ("Encryptor API across languages") names them in every language.
- **Payload ciphertext is delivered in the idiom of each binding**, always synchronously:
  - TypeScript returns it: each chunk call returns the payload ciphertext it produced, as a new `Uint8Array`, and
    `finalizeCryptainer()` returns the rest of it (`remainingPayloadCiphertext`) with the cryptainer document;
  - Java pushes it to the `OutputStream` given to `createOffloaded`, during each chunk call and at finalization;
  - Swift hands it to the closure, or writes it to the `FileHandle`, given to `init(offloaded:)`, during each chunk
    call and at finalization.

  An inline encryptor delivers none, its payload ciphertext being in the document. The bindings hold no file or
  stream of the caller beyond the destination given at creation, apart from the file helpers built on these calls.
- **A flightbox file** (`docs/specifications/flightbox_file_format.md`) is delivered in the same idiom, as whole
  file bytes: the label and the head at creation, at most one chunk item per chunk call, and the last chunk item with
  the tail at finalization. Its two commits to the storage device, after the head and after the tail (section 11 of
  the format specification), are made by the language layer, since the native layers write to memory only:
  - TypeScript cannot commit for the caller: `flightboxFileHead` and `remainingFileBytes` give the bytes, and the
    caller commits after writing each of them (`FileHandle.sync()` in Node.js); the Web Streams adapter commits
    nothing, browsers having no file sync outside OPFS synchronous access handles;
  - Java writes the head to the `FlightboxFileOutput` given to `createFlightboxFile`, then calls its `commit()`,
    before returning the encryptor, and does the same with the tail at finalization; the ready-made outputs
    `FlightboxFileOutput.of(FileChannel)` and `FlightboxFileOutput.of(FileOutputStream)` commit with `force(true)`;
  - Swift writes to the `FileHandle` given to `init(flightboxFile:)` and synchronizes it (`synchronize()`), or calls
    the write and commit closures given instead, at the same two points.

  The file helpers write the file under its temporary name `<name>.flightbox~`, created exclusively, and rename it
  without replacing an existing file once the tail is committed (section 11.3 of the format specification).
  The documents of a flightbox file are WA-CBOR.
- **Randomness comes from the operating system or the platform**, through the binding's random source (for
  instance `crypto.getRandomValues` in JavaScript); callers cannot supply their own randomness (no caller-supplied
  source, design Open Question 9). A deterministic generator exists only in a test build, behind
  the cargo feature `test-support`, which is off by default; each binding's release checks prove that its release
  artifact does not contain it.
- **Errors carry the status names of section 5.5** of the encryptor specification ("Error categories"), such as
  `WA_STATUS_INVALID_PROFILE`, with the library's description and error location. Each binding maps every error
  category of the library. The TypeScript binding fails to build when the library adds one; the native layer
  (`native_rust_ffi/`) fails its build or its tests (a unit test of `status.rs`).
- **The golden cases** of `golden_parity_cases/cases.json` are reproduced byte for byte by every binding, in every
  runtime it supports, with the test build's deterministic generator.
- **The locked crate versions** shared with `ports/reimplementations/rust/Cargo.lock` are the same: a binding with its
  own cargo workspace and lockfile checks them with `scripts/compare_locked_crate_versions.py`.
- **The Java host tools** (`wa_flightbox_test_driver`, with its batch mode, and `wa_flightbox_encrypt_file_cli`)
  join the interoperability suite of `ports/bindings/tests`, with parity checks against the other builds; the suite
  skips the subcommands that a build does not list. The duration of the suite is in
  [`java/README.md`](java/README.md#interop-suite-duration) ("Interop suite duration").
- **The Swift host tools** ([`swift/host_tools/`](swift/README.md#command-line-tool)) have the same
  `wa_flightbox_encrypt_file_cli`, run by that suite too, and a test driver reduced to `build-info`, so no parity
  checks; the golden cases compare the bytes of the Swift layer.

## Shared files

| Path | Purpose |
|---|---|
| `golden_parity_cases/generate_golden_parity_cases.py` | Generates `cases.json` by running the native Rust test driver (`wa_flightbox_test_driver encrypt-cryptainer --seed ...`, `WA_RUST_TEST_DRIVER`) on device profiles built with the interop suite's helpers |
| `golden_parity_cases/cases.json` | The golden cases, a JSON list: `name`, `profile_cbor_base64`, `payload_base64`, `chunk_sizes`, `metadata_cbor_base64` (or `null`), `document_format` (`"json"` or `"cbor"`), `offloaded`, `seed`, `start_time`, `cryptainer_base64`, `payload_ciphertext_base64`, `flightbox_file_hex` (the whole flightbox file, in hex, or `null`), and optional fields a binding may ignore |
| `golden_parity_cases/test_golden_parity_cases_fresh.py` | Regenerates the cases into a temporary directory and compares them with `cases.json`, case by case |
| `tests/test_binding_outputs_decryption.py` | Decrypts with wacryptolib, under strict validation, the cryptainers that a binding wrote with platform randomness into `WA_BINDING_OUTPUTS_DIR`, as listed by its `manifest.json` (cryptainer file, optional payload file, SHA-256 of the payload; a `.flightbox` file has no payload file, and is read with no finding), and those of the Rust and Swift command-line tools, whose messages it compares |
| `scripts/compare_locked_crate_versions.py` | Compares the versions of the crates common to `ports/reimplementations/rust/Cargo.lock` and a given lockfile, naming each difference |

The golden cases cover every payload cipher (`AES_CBC`, `AES_EAX`, `CHACHA20_POLY1305`), every asymmetric cipher
(`RSA_OAEP`, `ECIES_X25519`, `ML_KEM_768`), Shamir shared secrets and nested symmetric layers, in both document
formats, inline and offloaded, with and without metadata. Each case lists the chunk sizes to replay it with (0, the
whole payload in one call, then 1, 16, 17 and 4099 bytes), all of which give the same bytes.

21 of the cases are flightbox files, seven for each of the profiles `cbor_key_ciphertexts_01_single_layer_cbor`,
`synthetic_nested_symmetric_layers` and `synthetic_all_payload_algos`: chunk sizes of 1, 15, 16, 17 and 4099 bytes,
metadata with chunks of 17 bytes, and an empty payload. Since a flightbox file holds one chunk item per chunk call,
each of these cases has a single chunk size, and `flightbox_file_hex` holds the whole file; its `cryptainer_base64`
and `payload_ciphertext_base64` are those of the equivalent offloaded WA-CBOR cryptainer, the tail and the content of
the chunks.

To regenerate them, from the repository root, after building the Rust host tools
(`cargo build -p wa_flightbox_host_tools --features test-driver` in `ports/reimplementations/rust`), with wacryptolib importable:

```
PYTHONPATH=src python ports/bindings/golden_parity_cases/generate_golden_parity_cases.py
PYTHONPATH=src python -m pytest ports/bindings/golden_parity_cases ports/bindings/tests
```

Each case with metadata also has `metadata_description`, `null` otherwise: a JSON description of the metadata tree,
for bindings that encode metadata in their own language. A description is an object with a `type` and its content:
`null`; `boolean`, `text` with a `value`; `integer` with a `value` as a decimal string; `bytes` with a `base64`,
its content in base64; `uuid` with a `value` in canonical text form; `array` with `items`; `map` with `entries`, a list of
`{"key": ..., "value": ...}`, whose order does not matter since the encoders sort the keys. The freshness check
encodes every description with wacryptolib and compares the result with `metadata_cbor_base64`.

## Architecture of the Java and Swift bindings

One native layer, two edges, two language layers:

```
Java / Kotlin app --> org.witnessangel.flightbox (Java wrapper) --JNI--> |
                                                                          | wa_flightbox_ffi (binding_core, Rust)
Swift app ---------> WitnessAngelFlightbox (Swift layer) --C ABI--------> |   --> the Rust flightbox library
```

The cryptography, the validation of profiles and metadata, and the document writers are those of the Rust library,
reached only through its public API; the language layers hold no cryptographic code and re-validate nothing, and only
convert types (Java `Map`s and Swift `MetadataValue` trees to WA-CBOR metadata, native errors to exceptions), manage
the lifetime of the native objects and give the platform's idioms (streams and buffers in Java; `Data`,
`ContiguousBytes` and `FileHandle` in Swift, with synchronous calls, design D13).

Why bindings, and not a reimplementation in each language (design D1 to D4): an app loads device profiles and
metadata from outside its own code (provisioning, a server, a file), and the Rust library parses them in memory-safe
code, which a second implementation per language would have to match and be reviewed for; the binding gives the
bytes of the Rust library by construction, so each language is tested against the shared golden cases instead of a
full interoperability matrix. The two edges are written by hand (a C ABI and JNI, over a safe Rust core) rather than
generated by UniFFI or reached through JNA or the FFM API, which would add a runtime dependency, generated code that
nobody reads, or a second code path on Android (D2, D4). Why the Rust library and not the C library as the native
layer (D3): the C library is smaller (189,960 bytes against 856,000 for the Rust FFI library at `opt-level = 3`, and
766,704 at `"s"`, about 4.5 times, on `arm64-v8a`) and would need no C ABI edge for Swift, but it parses inputs in
memory-unsafe code, its limits are compile-time macros, and it reports allocation failures where the Rust library
aborts. The costs of the choice are a native library to build and ship for each platform (sizes below), the licence
situation of linking it (see "Licence"), and the abort on small allocation failure.

## The native layer of the Java and Swift bindings

`native_rust_ffi/` is a cargo workspace of its own holding the crate `wa_flightbox_ffi`, the one native library under
the Java wrapper and the Swift layer (OpenSpec change `add-java-swift-flightbox-bindings`, design D2 to D10):

- **`binding_core`**, safe Rust: profile loading with run-time limits, the encryptor state machine (open, finished,
  failed) behind a mutex, the pull model, the operating-system randomness and clock, the metadata decoding and the
  mapping of the library's error categories to the status values of the C library's `wa_status_t`.
- **`c_abi`** (cargo feature `c-abi`), for Swift: the functions of `include/wa_flightbox_ffi.h`, generated by
  cbindgen from the crate and committed, prefixed `wa_ffi_`. The fallible functions (profile loading, encryptor
  creation, chunk and finalizing calls) return an `int32_t` status; the release functions return nothing, and the
  getters return structs or `const char *`.
- **`jni_edge`** (cargo feature `jni`), for Java: `JNI_OnLoad` registers the static natives of
  `org.witnessangel.flightbox.NativeBridge` with `RegisterNatives`, so that a wrapper whose declarations do not match
  fails at load time, and throws every error as `org.witnessangel.flightbox.FlightboxException(int status, String
  location)`.
- **`test-support`** (cargo feature, tests only): deterministic creation from a seed and a start time, a panic entry
  point, live object counters, the length of the scratch buffer and whether it holds only zeros
(`scratchBufferLength`, `scratchBufferHoldsOnlyZeros` in Java), the number of random calls of a deterministic creation
(`randomCallCount` in Java, for the test driver's `random_call_count`), and a marker string that the release checks look for.

The crate uses only the public API of the Rust library, whose memory-safe decoder and validators parse the device
profiles and metadata that an app receives from outside its own code; this is the reason for a binding rather than a
Java or Swift reimplementation, or the C library (design D3). In the shipped crate, `unsafe` code exists only in the two edge
modules, each block stating why it is sound (tests may use `unsafe`).

### Conventions of the edges

- **Outputs.** Each chunk call returns the payload ciphertext it produced, and finalization the rest of the payload
  ciphertext and then the cryptainer document. Through the C ABI the bytes are lent until the next call on the
  encryptor (chunk calls) or its release (finalization). Through JNI they are new `byte[]`, or `null` when empty.
- **Flightbox files.** `wa_ffi_encryptor_create_flightbox_file` (JNI: `createFlightboxFileEncryptor`, with
  `flightboxFileHead`) creates the encryptor over an in-memory destination whose commit does nothing, and returns the
  label and the head, lent until finalization or release through the C ABI. Chunk calls return whole chunk items,
  and finalization the last chunk item and the tail, the tail being also the cryptainer document. The document format
  passed must be WA-CBOR. The header `include/wa_flightbox_ffi.h` states the two commit points left to the language
  layer.
- **Inputs.** Direct `ByteBuffer`s and Swift bytes are read in place. Java arrays are copied in windows of at most
  64 KiB into a scratch buffer of the encryptor, wiped before the call returns. A read-only heap `ByteBuffer` is
  copied whole into an array of the wrapper, zero-filled after use, so that its call stays one chunk call.
- **Metadata** is given as WA-CBOR bytes, or none, and decoded by the Rust library under the profile's limits.
- **Concurrency.** Calls on one encryptor must not overlap: an overlapping call gives `WA_STATUS_WRONG_STATE`
  instead of undefined behaviour. A handle must not be released while a call on it runs, which both language layers
  guarantee with their own lock.
- **Panics** are caught at both edges and reported as `WA_STATUS_INTERNAL_ERROR`; the encryptor concerned then
  refuses every operation. The release profile of the workspace sets `panic = "unwind"` for this, which the build
  script of the crate asserts. A caught panic still prints its message on the standard error stream.
- **Aborts.** A second panic during the unwinding of a first one, or the failure of a small allocation inside the
  Rust library, aborts the process. `WA_STATUS_OUT_OF_MEMORY` is reported only for the buffers whose size comes from the
  caller or from an input (inline payload ciphertexts, decoded profiles and metadata, the 64 KiB scratch buffer), as
  in the Rust library (`ports/reimplementations/rust/README.md`, "Allocation failures and panics").

### Native builds and sizes

`native_rust_ffi/build_native_libraries.sh`, from Git Bash on Windows, Linux or macOS, builds the JNI library for the
Android ABIs `arm64-v8a`, `armeabi-v7a` and `x86_64` (NDK r30, API level 24, 16 KB page alignment) and for the
desktop host, plus on macOS the C ABI static libraries of the iOS device, iOS simulator and macOS slices (iOS 15,
macOS 12), run on macOS 27.3 with Xcode 27.3. Each in a release and a
test-support variant; release libraries must pass the release check, and the 64-bit Android libraries the alignment
check. The libraries are built from a staged copy of the sources, so that they do not depend on the directory of the
checkout; `check-reproducibility` compares two builds made from two directories (`--apple` for the Apple libraries,
which are identical). `build_native_libraries.sh --help` lists the options.

Stripped library sizes in release and test-support variants, measured on 2026-12-09 for the Android and Windows libraries, on 2026-12-10 for `linux-x86_64`, on 2026-12-19 for macOS and the Apple slices and on 2026-12-20 for `linux-aarch64` (Rust 1.96.1, `opt-level = 3`, LTO, one codegen unit; the release profile used `opt-level = "s"` until then, whose figures of 2026-11-23 are given in the last column):

| Library | Release | Test-support | Release at `opt-level = "s"` |
|---|---|---|---|
| Android `arm64-v8a` | 856,000 bytes | 873,072 bytes | 766,704 bytes |
| Android `armeabi-v7a` | 592,628 bytes | 602,628 bytes | 528,588 bytes |
| Android `x86_64` | 978,880 bytes | 998,752 bytes | 876,624 bytes |
| Desktop `windows-x86_64` (`wa_flightbox_ffi.dll`) | 793,088 bytes | 821,760 bytes | 653,824 bytes |
| Desktop `linux-x86_64` (WSL, Ubuntu 24.04, built 2026-12-10) | 953,384 bytes | 973,176 bytes | 855,904 bytes (test-support 874,168) |
| Desktop `linux-aarch64` (virtual machine, Ubuntu 24.04, built 2026-12-20) | 858,512 bytes | 858,512 bytes | |
| Apple `aarch64-apple-ios`, static archive | 6,201,232 bytes (`__text` of the crate object: 437,668) | 6,207,552 bytes | 6,036,296 bytes (`__text` of the crate object: 328,960); test-support 6,042,176 bytes |
| Apple `aarch64-apple-ios-sim`, static archive | 6,188,656 bytes (`__text` of the crate object: 436,532) | 6,194,912 bytes | 6,022,872 bytes (327,788); test-support 6,028,712 bytes |
| Apple `x86_64-apple-ios`, static archive | 6,127,312 bytes (`__text` of the crate object: 541,016) | 6,133,120 bytes | 5,938,528 bytes (412,332); test-support 5,943,672 bytes |
| Apple `aarch64-apple-darwin`, static archive | 6,136,120 bytes (`__text` of the crate object: 427,592) | 6,142,368 bytes | 5,966,984 bytes (314,716); test-support 5,972,776 bytes |
| Apple `x86_64-apple-darwin`, static archive | 6,181,464 bytes (`__text` of the crate object: 541,032) | 6,187,472 bytes | 5,996,152 bytes (412,642); test-support 6,001,504 bytes |
| Apple slice `ios-arm64` | 6,201,232 bytes | 6,207,552 bytes | |
| Apple slice `ios-arm64_x86_64-simulator` | 12,316,016 bytes | 12,328,080 bytes | |
| Apple slice `macos-arm64_x86_64` | 12,317,632 bytes | 12,329,888 bytes | |
| Desktop `macos` (universal arm64 and x86_64 dylib) | 1,650,104 bytes | 1,699,544 bytes | |
| C library, Android `arm64-v8a`, for comparison | 189,960 bytes | | |

The Android libraries grew by 11 to 12 %, the Windows DLL by 21 % (653,824 to 793,088 bytes). The two `linux-aarch64` files have the same size because the linker aligns the data section to 64 KB in the file; the test-support one holds 13,640 more bytes of code and data (844,303 against 830,663, as `size` counts them). The `linux-x86_64` library, built in WSL on 2026-12-10, grew by 11.4 % (855,904 to 953,384 bytes). The `__text` of the Apple crate objects grew by 31 to 36 %, the archives by 3 % only, most of them being the standard library. The Android, Windows and `linux-x86_64` figures predate the key wiping fix of 2026-12-19 in the Rust library, and all but those of `linux-aarch64` predate its completion of 2026-12-20 (`design.md`, "Implementation notes of the macOS run"), which these libraries contain too.

The C library figure is a stripped shared library of `ports/reimplementations/c-language/` with Mbed TLS 3.6.8 and
mlkem-native (`MinSizeRel`), without JNI glue or operating-system hooks.

The Apple archives at `opt-level = 3` are those of `build_native_libraries.sh --apple`, the figures per target being
those of the merged slices split with `lipo -thin`. Those at `opt-level = "s"` were built on Windows with the same
`--crate-type staticlib`. An archive is not stripped and holds the whole standard library and `compiler_builtins`, of
which the linker keeps only what is used; the `__text` section of the object of the crate, measured with `llvm-size`, is
closer to the code added to an app. A minimal SwiftUI app linking the package for arm64 iOS has an executable of 677,176
bytes, 493,884 of them in `__text` (Release archive, unsigned).

Cargo drops LTO when an `rlib` is among the crate types, as in the manifest of `wa_flightbox_ffi`. The Apple libraries
are therefore built with `cargo rustc --crate-type staticlib`. The JNI libraries are still built with every crate type. The
macOS one has no LTO, whatever the table caption says (765,344 bytes for arm64, 731,840 with LTO); the others are built
by the same command and were not checked.

### Checks

From `ports/bindings/native_rust_ffi/`:

```
cargo test --locked
cargo test --locked --features c-abi,test-support      # C ABI tests, golden case replay, secret wiping
cargo test --locked --features jni,test-support
cargo clippy --locked --all-targets --features c-abi,jni,test-support
cargo deny --all-features check
python ../scripts/compare_locked_crate_versions.py Cargo.lock
python check_header_freshness.py                       # cbindgen 0.29.4, from CBINDGEN or the PATH
python check_unsafe_code_placement.py
MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test --features c-abi,test-support --test c_abi_boundary
cargo bench --bench chunk_encryption_overhead
bash build_native_libraries.sh
```

The Java wrapper has its own checks, listed in [`java/README.md`](java/README.md#building-and-testing): the JVM tests on
JDK 11 and 25, under `-Xcheck:jni` and against the release library, the Android archive checks, and the instrumented
tests on emulators. The Swift layer's are in [`swift/README.md`](swift/README.md#building-and-testing)
(`build_and_test_swift_bindings.sh`). The tox environments `java_flightbox` and `swift_flightbox` run the whole
sequence, and the CI jobs `java-flightbox`, `java-flightbox-hosts` and `swift-flightbox` run it on the pull request;
the jobs are written, and have not been run yet.

### Secret hygiene

Keys, shards, ephemeral private keys, shared secrets and plaintext key structs are created, used and wiped in Rust,
and never cross either edge; an encryptor released in any state wipes them, which a test checks under a scanning
allocator. Nothing wipes what the app's runtime holds: the plaintext in the app's own buffers, copies made by the
garbage collector or by copy-on-write, and an encryptor that is never closed, which the Java wrapper reclaims only at
a later creation after collection. Process memory (swap, core dumps) and memory compression are outside the library's
control, as for every implementation (section 8 of the encryptor specification). Payload chunks given as direct
buffers or Swift bytes are read in place; chunks copied from Java arrays go through the wiped native scratch buffer,
and a read-only heap `ByteBuffer` through a copy that is zero-filled after use.

The profile, the metadata and every output are public data by the specification: the metadata is in clear in the
cryptainer, and the library wipes secrets, not these.

### Licence

The repository is GPL-2.0-or-later, and an app linking the native library, dynamically through JNI or statically on
Apple platforms, is a combined work under the GPL. Google Play accepts GPL apps whose source is offered. The App
Store's terms are widely held to conflict with GPL distribution; closed-source and App Store apps would need another
licence from the copyright holder.

The licences of the crate's dependencies (`jni`, `getrandom`, the RustCrypto crates, `zeroize`) are MIT, Apache-2.0 or
BSD-3-Clause (`x25519-dalek` 3.0.0, `curve25519-dalek` 5.1.0 and `subtle` 2.6.1 are BSD-3-Clause, through the RustCrypto
backend), all allowed by `deny.toml` and checked by `cargo deny`. The Java JAR has one dependency, JSpecify
(Apache-2.0, an `api` dependency), and Apache-2.0 is compatible with GPL-3.0, which "or later" allows. cbindgen
(MPL-2.0) is a build tool, not linked; that its generated header is not a derivative of it is a reading that nobody
has verified.

The legal readings in this section (the App Store conflict, the status of the generated header) are not verified, and
no technical check settles them. Whether to offer another licence or an exception is for the author to decide (design,
Open Question 3).
