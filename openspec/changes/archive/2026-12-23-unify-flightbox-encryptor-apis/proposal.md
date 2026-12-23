## Why

The flightbox encryptor now exists in six languages: C, Rust and Go have their own implementations; TypeScript, Java and Swift are bindings over the Rust library. Each one was designed in its own change, and their public APIs drifted apart, although they do the same thing. The same operation has different names (`finalize` in C, Rust, Go and TypeScript, `finish` in Java and Swift). Metadata is a separate argument in some languages and an option in others. The limits have other names in TypeScript. Go lacks the one-call helper. Only some languages have the getters, the version information and the constants. Error messages have five different layouts. A developer who knows one binding, or who reads the shared documentation, cannot predict another binding's API. Fixes are also harder to carry from one tree to the next. The inventory is in `___REPORT_FEATURES_AND_PUBLIC_API.md` (sections 4 and 5).

None of these APIs is published yet. C, Rust and Go have no release; the TypeScript package is `private` 0.1.0; the Java artifacts are not published; Swift has never been run on Apple platforms. So now is the last moment to align them without deprecation cycles.

## What Changes

- **BREAKING** (all six languages): the operation that ends payload encryption, adds the authentication data and produces the `FINISHED` cryptainer is named **`finalize_cryptainer`** in every language (`finalizeCryptainer` in TypeScript, Java and Swift, `FinalizeCryptainer` in Go, `wa_cryptainer_encryptor_finalize_cryptainer` in C). It replaces `finalize` in C, Rust, Go and TypeScript, and `finish` in Java and Swift. The bindings' internal layers follow: the C ABI function `wa_ffi_encryptor_finish` becomes `wa_ffi_encryptor_finalize_cryptainer`, and the JNI native and the WebAssembly handle method are renamed alike. CPython's `CryptainerEncryptionPipeline` gains `finalize_cryptainer()`, and its `finalize()` raises an error naming `finalize_cryptainer()`, without a deprecation period (decided on 2026-12-21, although wacryptolib is published).
- **BREAKING**: the choice between inline and offloaded ciphertexts is made by two creation calls in every language, `createInline` and `createOffloaded` (with idiomatic spellings, and Swift's `init(inline:)` and `init(offloaded:)`). These calls replace the C `ciphertext_location` option, the Go `PayloadSink` option and the TypeScript `ciphertextLocation` option. Rust's `create` becomes `create_inline`.
- **BREAKING**: cryptainer metadata is a separate, optional argument of the creation calls, right after the profile, in every language. The `metadata` and `metadataCbor` options of TypeScript are replaced by a `CryptainerMetadata` class, as in Java and Swift. The Go `Metadata` option becomes an argument.
- **BREAKING**: common names:
  - chunk calls: `encrypt_chunk` / `encryptChunk`; Go keeps `io.Writer`, Swift keeps `encrypt(chunk:)`;
  - one-call helpers: `encrypt_payload_in_one_call` / `encryptPayloadInOneCall`;
  - limits: `EncryptorLimits` with `maxKeyCipherNestingDepth`, `maxCborNestingDepth`, `maxRsaModulusBits`. This renames the TypeScript `FlightboxLimits` fields and the Go `Limits`;
  - finished cryptainers: `document` for the serialized cryptainer (TypeScript's `cryptainer` field today) and `documentFormat` (Go's `Format()` today);
  - file helpers: `encryptToFiles`, `normalizeCryptainerBasename`, `cryptainerFileName`, returning an `EncryptedFiles` result.
- New common members where some languages lack them:
  - a Go one-call helper;
  - `documentFormat` and `isOffloaded` getters on every encryptor;
  - `limits` on every loaded profile;
  - a `cryptainerSuffix` on every finished cryptainer;
  - an offloaded payload suffix constant in C;
  - `close()` on Swift device profiles;
  - a public Go file helper, so that Go matches the TypeScript (Node.js), Java and Swift helpers.
- Version and build information in every public API:
  - the library version;
  - the implementation;
  - the crypto backend;
  - the enabled document formats.
- One error message layout everywhere: `WA_STATUS_<NAME>: <description> (at <location>): <detail>`, the location and detail parts being omitted when empty. The C encryptor creation reports an error location, as profile loading already does.
- Documentation:
  - `ports/bindings/README.md` states the real output convention: returned by each call in TypeScript, pushed to a stream, closure or file handle in Java and Swift. It no longer promises an `async` Swift API.
  - The encryptor specification gains a cross-language API table.
  - Each README follows the common vocabulary.
- Unchanged: wire formats, cryptainer bytes, error categories, behaviour on every input, the native C ABI of `wa_flightbox_ffi` (internal to the bindings) apart from its renamed finalizing function, and MicroPython, which stays a step-1 port with its own input model.

## Capabilities

### New Capabilities
- `flightbox-encryptor-api`: the public API contract shared by every flightbox encryptor implementation and binding, covering:
  - the common operations and their names in each language (load a profile, create an inline or offloaded encryptor, encrypt chunks, finalize the cryptainer, write the finished cryptainer, one-call helper, close);
  - the metadata argument, limits and options, getters and constants;
  - the error message layout, version and build information, and file helpers;
  - the permitted language idioms.

### Modified Capabilities
- `go-flightbox-encryptor`: requirement "Error reporting", whose scenario names `Finalize` and `NewEncryptor`, which become `FinalizeCryptainer`, `NewInlineEncryptor` and `NewOffloadedEncryptor`.
- `java-flightbox-bindings`: requirement "Java finishing and finished cryptainers", which names the operation `finish` and becomes `finalizeCryptainer`.
- `swift-flightbox-bindings`: requirement "Swift chunk encryption and finishing", likewise.

The last two capabilities become main specs when `add-java-swift-flightbox-bindings` is archived, which this change waits for.

The other capabilities need no delta:
- `c-flightbox-encryptor`, `rust-flightbox-encryptor`, `rust-flightbox-wasm` and `typescript-flightbox-bindings` describe behaviour without naming the renamed identifiers. Their word "finalization" matches the new name.
- `rust-flightbox-ffi` (from `add-java-swift-flightbox-bindings`) speaks of "the finalization of the encryptor" without naming the C function.

## Impact

- Ordering: to be applied after `add-java-swift-flightbox-bindings` is archived (46 of 60 tasks done), since it changes the Java and Swift layers that change is completing. It is independent of the planned renaming of `ports/bindings/native_rust_ffi` and `ports/bindings/golden_parity_cases` (`___PLAN_RENAME_BINDINGS_DIRS.md`), which can come before or after.
- C (`ports/reimplementations/c-language/`):
  - `include/wa_flightbox/wa_cryptainer_encryptor.h`, `wa_document_formats.h`, a new version header;
  - `src/`, the two tools, the unit tests and the fuzzers.
- Rust (`ports/reimplementations/rust/`): `wa_flightbox` (encryptor, limits, finished cryptainer, a version constant), the host tools, the conformance crate, the footprint probe and the fuzz targets.
- Go (`ports/reimplementations/go/`): `flightbox/` (new creation functions, `FinalizeCryptainer`, `EncryptorLimits`, the one-call helper, a public file helper moved out of `internal/hosttools`, version), `cmd/`, the tests.
- Bindings:
  - TypeScript: `src/`, `src/testing/`, the Web Streams and Node.js helpers, the tests, the d.ts snapshot if any.
  - Rust glue: `ports/bindings/typescript/rust/` (the handle method renamed).
  - Native layer: `ports/bindings/native_rust_ffi/` (the finalizing function of the C ABI and the JNI native renamed, the header regenerated, the build information content).
  - Java: `ports/bindings/java/` (`finalizeCryptainer`, `encryptPayloadInOneCall`, `EncryptedFiles`, `normalizeCryptainerBasename`, error message, build information, Kotlin check).
  - Swift: `ports/bindings/swift/` (`finalizeCryptainer`, the renamed C ABI call, `DeviceProfile.close()`, `isOffloaded`, renamed helpers, build information).
  - The golden-case replays in each binding.
- CPython: `src/wacryptolib/cryptainer/_encryption_pipeline.py` (`finalize_cryptainer()`, and a `finalize()` that raises an error naming it), its call sites in `sensor.py` and `cryptainer/_shortcuts.py`, the tests, a CHANGELOG entry.
- Interop: the pytest suites and test drivers keep their command-line protocol. Only `build-info` output gains the common fields.
- Docs: `docs/flightbox_specifications/flightbox_encryptor_specification.md` (section 10), `ports/bindings/README.md`, the READMEs of the C, Rust, Go, TypeScript, Java and Swift trees, the CHANGELOG.
- Out of scope:
  - the MicroPython port;
  - CPython's other APIs, including `PayloadEncryptionPipeline.finalize()` and `EncryptionNodeBase.finalize()`, which produce no cryptainer;
  - the async APIs;
  - the exposure of a profile's root keychain uid and key count beyond Rust and Go;
  - file helpers in the `no_std` Rust library and in the C library, which target devices without a filesystem API (their host tools keep theirs).
