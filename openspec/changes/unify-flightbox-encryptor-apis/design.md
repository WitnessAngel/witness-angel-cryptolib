## Context

The six encryptors produce byte-identical cryptainers and share error categories, golden cases and interop suites, but their public APIs were designed one change at a time (inventory: `___REPORT_FEATURES_AND_PUBLIC_API.md`, sections 3 to 5). Three facts shape the approach:

- The three bindings wrap the Rust library through two internal layers, the WASM glue (`ports/bindings/typescript/rust/`) and `wa_flightbox_ffi` (`ports/bindings/native_rust_ffi/`). Renaming in Rust therefore ripples into both layers. Their own boundaries change only for the finalizing entry point, which is renamed at every level (D1): the C ABI function `wa_ffi_encryptor_finish`, the package-private JNI native, and the method of the WASM handle.
- Nothing outside CPython is published, so the renames are made without aliases. CPython is published on PyPI, but its rename is made without a deprecation period too (decided on 2026-12-21): `finalize()` raises an error naming its replacement.
- `add-java-swift-flightbox-bindings` is still open (46 of 60 tasks) and edits the same Java and Swift files.

## Goals / Non-Goals

**Goals:**
- One name per concept across C, Rust, Go, TypeScript, Java and Swift, as listed in `specs/flightbox-encryptor-api/spec.md`.
- No change of bytes, behaviour or error categories: every golden case, test vector and interop test passes unchanged, apart from renamed calls.
- A mechanical, reviewable rename. Each tree changes in its own commits, and the tree builds and passes its tests after each step.

**Non-Goals:**
- Identical signatures. Parameter order, optional parameters, error mechanisms and resource release stay idiomatic (D4).
- Changing the internal C ABI of `wa_flightbox_ffi`, the JNI bridge or the WASM glue beyond their renamed finalizing entry point, or the test-driver command-line protocol (only the `build-info` fields grow).
- Async APIs, new features, or MicroPython.

## Decisions

### D1. `finalize_cryptainer` is the common name of the finalizing operation
The operation ends step 2, runs step 3 and writes `cryptainer_state: "FINISHED"`. Its name is `finalize_cryptainer` (`finalizeCryptainer`, `FinalizeCryptainer`, `wa_cryptainer_encryptor_finalize_cryptainer`), chosen by the author on 2026-12-10 over the bare `finish` of an earlier draft of this change:

- **It is explicit at the call site.** `encryptor.finalizeCryptainer()` says what is produced, while `encryptor.finish()` only reads well once the variable's type is known. It is also the verb plus object of the other calls: `encryptChunk`, and C's `wa_cryptainer_encryptor_write_cryptainer`.
- **The compound name avoids the clashes of the bare `finalize`**, which names garbage-collection machinery in most of the covered languages:
  - `Object.finalize()` in Java, which `finalizeCryptainer()` doesn't override;
  - `weakref.finalize` in Python;
  - finalizers (`runtime.SetFinalizer`) in Go;
  - `FinalizationRegistry` in JavaScript.
- **Small change for most trees.** C, Rust, Go, TypeScript and CPython keep the "finalize" vocabulary they already use, as do the existing main specs ("a chunk after finalization", D10). Only Java and Swift change verb, from `finish`.

**Accepted trade-off:** the call is named "finalize", while its result keeps the names `FinishedCryptainer` and `cryptainer_state: "FINISHED"`, which are part of the wire format and of four public APIs. The TypeScript binding's own `FinalizationRegistry` stays a private detail of its implementation file.

The internal layers follow the public name (the author's choice), so that a call can be traced through every level under one name:
- the C ABI `wa_ffi_encryptor_finish` becomes `wa_ffi_encryptor_finalize_cryptainer`;
- the JNI native `finishEncryptor` becomes `finalizeCryptainer`;
- the WASM handle method `finalize` becomes `finalizeCryptainer`.

Other names considered:
- the bare `finalize`: the GC clashes above;
- `finish`: too generic outside its type, though it matches `FINISHED`;
- `finish_cryptainer`: explicit and matching `FINISHED`, but a change of verb in five trees instead of two;
- `seal`: it already names the HPKE seal, and AEAD encryption in general;
- `complete`: says nothing of the result;
- `close`: names the release of resources;
- `end`: means "no more writes" in Node.js streams.

### D2. Two creation calls select the ciphertext location
Rust (`create` / `create_offloaded`), Java (`createInline` / `createOffloaded`) and Swift (`init(inline:)` / `init(offloaded:)`) already select the ciphertext location by the call itself, and Rust uses the type system for it (`NoPayloadSink`). C (an option and a sink in the options), Go (a nil or non-nil `PayloadSink`) and TypeScript (a `ciphertextLocation` string) switch on a value instead. Separate calls make the payload destination a required argument exactly when it is needed, and remove an invalid combination: an offloaded C encryptor with no sink. Rust's `create` becomes `create_inline` so that neither variant is the implicit one.

In TypeScript, `createOffloaded` takes no destination, because the ciphertext is returned by each call. The C options lose `ciphertext_location` and `payload_ciphertext_sink`. The Go options lose `PayloadSink` and `Metadata`.

Rejected: keeping the option everywhere and adding it to Java, Rust and Swift. This would lose Rust's compile-time guarantee and bring back the sink-without-offloading case.

### D3. Metadata is an argument, wrapped where the binding converts it
Four of the six languages already take metadata as a separate argument, as CPython does (`cryptainer_metadata=`). Go and TypeScript move it out of their options.

TypeScript gets a `CryptainerMetadata` class (`of(tree)`, `fromWaCbor(bytes)`), as Java and Swift have. Conversion errors are then raised when the metadata is built, with their location kept (`metadata.sensors[2]`), and a metadata object can be reused across encryptors without being converted again. Its internal content is the WA-CBOR bytes, as in Java. Go keeps `map[string]any` plus `DecodeMetadataFromCBOR`, and C and Rust keep their value trees: these languages have no binding conversion step to wrap.

### D4. Idioms that stay different
- **Payload ciphertext delivery:**
  - returned by each call in TypeScript;
  - an `OutputStream` in Java;
  - a closure or `FileHandle` in Swift;
  - a sink in C and Rust;
  - an `io.Writer` in Go.

  Forcing returned bytes onto Java and Swift would add a copy per chunk and lose streaming to files. The bindings README is corrected instead.
- **Chunk call:** Go keeps `Write` and `ReadFrom`, so that `io.Copy` works; Swift keeps `encrypt(chunk:)` (argument label).
- **Release:**
  - `destroy` in C;
  - drop in Rust;
  - `Close` in Go (encryptor only; a Go profile holds no secret);
  - `close()` plus `AutoCloseable` or `Symbol.dispose` in the bindings.
- **Errors:** status codes in C, `Result` in Rust, `error` in Go, exceptions or `throws` in the bindings. Field names stay idiomatic (`kind`, `getStatus()`, `status`).
- **Optional parameters** come last in TypeScript and Swift. So `encryptPayloadInOneCall(profile, payload, metadata?, options?)`, while C, Rust, Go and Java keep `profile, metadata, options, payload`.

### D5. Names of the finished cryptainer's members
The serialized cryptainer is called the **document** everywhere, as in Java (`getDocumentLength`) and Swift (`document`): TypeScript's `cryptainer` field becomes `document`.

Rust's `FinishedCryptainer::write_cryptainer(sink)` becomes `write_to(sink)`, in line with `writeTo` (Java), `write(to:)` (Swift) and `WriteTo` (Go). C keeps `wa_cryptainer_encryptor_write_cryptainer`, since its finished state lives in the encryptor and a C function name needs its object.

Go's `Format()` becomes `DocumentFormat()`. Rust and Go gain `cryptainer_suffix()` / `CryptainerSuffix()`. The tree accessors `cryptainer()` (Rust) and `Cryptainer()` (Go) stay as language extras.

### D6. Error message layout
The layout is `WA_STATUS_<NAME>: <description> (at <location>): <detail>`. The leading status name is what TypeScript and Swift print today; it is greppable and matches the C names in logs. ` (at <location>)` is what Rust and Go print today. `: <detail>` is Go's wrapping convention (a sink's error), which TypeScript's `(detail)` joins. Java's `description [WA_STATUS_X] at location` changes.

Only the text changes. Error kinds, locations and detail fields keep their accessors.

### D7. Version and build information
The content reuses the keys of `wa_flightbox_ffi`'s build information: `implementation`, `version`, `backend`, `document_formats`, `test_support`, plus `native_library_version` in the bindings. Each language exposes it in its idiom:

| Language | Version | Build information |
|---|---|---|
| C | `WA_FLIGHTBOX_VERSION` (from the CMake project version) | `wa_flightbox_get_build_information()`: a static JSON string |
| Rust | `wa_flightbox::VERSION` (`CARGO_PKG_VERSION`) | `build_information::<B>()`: a struct, with the backend named by a new associated constant `CryptoBackend::NAME` |
| Go | `flightbox.Version` | `flightbox.GetBuildInformation()`: a struct |
| TypeScript | `FLIGHTBOX_VERSION` | `getBuildInformation()`: a frozen object, read from the module's JSON |
| Java | `FlightboxLibrary.getVersion()` | `FlightboxLibrary.getBuildInformation()` |
| Swift | `FlightboxLibrary.version` | `FlightboxLibrary.buildInformation` |

Versions stay per tree (the CMake project, the Cargo workspace, `package.json`, Gradle). The Go and Swift constants are bumped by hand, and a unit test of each tree compares them with the version written in its README.

The test drivers' `build-info` subcommand prints the same object, which the interop suite already parses. `implementation` and `backend` are already there for Go and Rust; the other fields are added.

Adding `NAME` to the Rust backend trait breaks third-party backends. Since none is published, this is accepted.

### D8. File helpers
TypeScript's `encryptFileToCryptainer` becomes `encryptToFiles` and keeps its parameter object. Java's `CryptainerFiles.encryptToFiles` returns a new `EncryptedFiles` (`getCryptainerFile()`, `getPayloadFile()` nullable) instead of a `File`, and throws `FileAlreadyExistsException` (a subclass of `IOException`, so callers still compile). Java's `cryptainerFileName` keeps its meaning and gains `normalizeCryptainerBasename`. TypeScript gains `cryptainerFileName`. Swift renames `normalizedBasename` to `normalizedCryptainerBasename` and gains `cryptainerFileName(basename:format:)`.

Go promotes the file logic of `internal/hosttools` (temporary file, sync, rename, refusal to overwrite) to a public `flightbox.EncryptToFiles(profile, metadata, source io.Reader, directory, basename string, offloaded bool, options) (EncryptedFiles, error)`, and its CLI calls it.

C and Rust keep their file code in their host tools. Their libraries target devices without a portable file API (spec non-goal).

### D9. CPython rename without deprecation
`CryptainerEncryptionPipeline.finalize_cryptainer()` holds the former body of `finalize()`. `finalize()` stays only to raise a `RuntimeError` naming `finalize_cryptainer()`, leaving the pipeline untouched, and `__init_subclass__` raises a `TypeError` for a subclass defining `finalize()`, whose override the library would otherwise silently skip. Its internal callers (`sensor.py`, `_shortcuts.py`) call `finalize_cryptainer()`.

A deprecation period was first implemented (an alias emitting a `DeprecationWarning`), then dropped on 2026-12-21 at the maintainer's request: an error now is clearer than a warning that the default filters hide.

The CHANGELOG marks the rename as breaking. `PayloadEncryptionPipeline.finalize()` and `EncryptionNodeBase.finalize()` produce no cryptainer, only payload ciphertext and integrity tags, so `finalize_cryptainer` would misname them. They keep their name, and `_encryption_pipeline.py` keeps calling `PayloadEncryptionPipeline.finalize()`.

### D10. Existing specs keep their wording
The main specs of C, Rust, TypeScript and the WASM glue, and `rust-flightbox-ffi`, describe behaviour ("a chunk after finalization") without naming the call, and their wording already matches `finalize_cryptainer`, so they get no delta. Only the requirements that name identifiers are modified: Go's "Error reporting", and the Java and Swift requirements that require `finish`. The Java and Swift deltas target main specs that `add-java-swift-flightbox-bindings` creates when archived, which is why this change is archived after it.

## Risks / Trade-offs

- [Conflicts with the open Java and Swift change] → Apply after `add-java-swift-flightbox-bindings` is archived. If that is delayed, rebase the Java and Swift tasks of this change on top of it, since both touch the same files.
  - _Overlap analysis and agreed order (task 1.1, 2026-12-20)._ Neither `add-java-swift-flightbox-bindings` (58 of 60 tasks) nor `add-swift-flightbox-cli` (15 of 18) is archived, and neither can be soon: what remains of them needs hardware or services that this machine lacks. Their open tasks are:
    - `add-java-swift-flightbox-bindings` 7.3 (the CI jobs `java-flightbox`, `java-flightbox-hosts` and `swift-flightbox` passing on a pull request) and 7.4 (the Swift tests on a physical iPhone). Both run the existing code and edit at most `.github/workflows/ci.yml` and the READMEs' records of runs.
    - `add-swift-flightbox-cli` 3.1 (a parity run of the interop suite with a third build), 4.3 (its CI job passing) and 5.3 (`openspec validate`). They touch the interop suite's test code and the change's own artifacts at most.

    None of these tasks adds, removes or renames a Java or Swift public declaration, nor a symbol of `wa_flightbox_ffi`, so this change does not wait for them. Agreed order: this change is implemented now, on its own branch from `dev`; the two open changes finish their remaining tasks against the renamed API (their CI jobs and the iPhone run then exercise the new names, which needs no edit of their task lists); they are archived first, which creates `openspec/specs/java-flightbox-bindings/` and `openspec/specs/swift-flightbox-bindings/`; this change is archived after them, its MODIFIED deltas targeting those specs. `add-swift-flightbox-cli` task 5.4 asks that the Swift renames include its host tool in `ports/bindings/swift/host_tools/`, which task 8.1 does.
- [A missed rename leaves one language on an old name] → A check script lists the public declarations of each tree (C headers, `pub` items, exported Go identifiers, the TypeScript `.d.ts`, Java public members, Swift `public` declarations) and fails on a bare `finalize` or `finish`, `wa_ffi_encryptor_finish`, `ciphertextLocation`, `encryptInOneCall`, `FlightboxLimits` and the other retired names. The check runs in each tree's build-and-test script.
- [Breaking changes for unknown early adopters of the unpublished trees] → Accepted. One CHANGELOG entry lists every rename, old name to new name.
- [CPython callers of `finalize()` break on upgrade] → The error names `finalize_cryptainer()`, and subclasses overriding `finalize()` fail at import rather than being silently skipped.
- [Metadata conversion in TypeScript moves from creation to `CryptainerMetadata.of`] → Locations keep the `metadata.` prefix, and the existing metadata tests are kept with the new entry point.
- [The Rust trait constant breaks out-of-tree backends] → None exist. Documented in the Rust README.

## Migration Plan

1. Rust library first (`create_inline`, `encrypt_chunk`, `finalize_cryptainer`, `write_to`, getters, `VERSION`, `build_information`, `CryptoBackend::NAME`), then its host tools, conformance crate, footprint probe and fuzzers.
2. The internal layers over Rust: the WASM glue and `wa_flightbox_ffi`. Their finalizing entry points are renamed (C ABI, JNI native, WASM handle method); their other boundaries are unchanged, apart from the build information content.
3. C library, tools and tests.
4. Go library, `cmd/` and tests.
5. TypeScript, Java and Swift layers, their tests and golden-case replays.
6. CPython (`finalize_cryptainer()`, and a `finalize()` that raises).
7. Docs (specification section 10 and the API table, the READMEs, the CHANGELOG) and the retired-name check.

Each step ends with that tree's tests and the interop suite where the tree takes part. Rollback is a revert of the step's commits; no data, file or wire format changes.

## Implementation decisions (2026-12-20)

Choices made while applying the tasks, where the decisions above left room; each is the option closest to them.

- **Internal layers.** The WebAssembly handle's method is `finalize_cryptainer`, in the snake_case of the module's other methods (`encrypt_chunk`), rather than the `finalizeCryptainer` of task 3.1: the handle is internal, and only the TypeScript layer calls it. The build information of `wa_flightbox_ffi` names `implementation` `rust` and adds `native_library_version`, equal to the crate's version; each language layer reports its own `implementation`. The Rust library's own `test_support` is always false: the deterministic generator lives in the bindings' test builds and the test driver, not in `wa_flightbox`.
- **Retired names check.** `scripts/flightbox/check_retired_api_names.py` also checks the `ffi` tree (`wa_flightbox_ffi`'s header and edges), and its patterns are per language, since a name retired in one language can be legitimate in another (`PayloadEncryptionPipeline.finalize()` in CPython, the cryptainer field `ciphertext_location`).
- **C.**
  - The locations of metadata errors are relative to the metadata root, without a `metadata.` prefix (`sensors[2]`), as in Go; a root that is not a map has no location.
  - The metadata check also refuses texts and keys that are not valid UTF-8, which the C value tree cannot otherwise guarantee.
  - The command-line tool and the test driver pass no location buffer at creation (their metadata comes from their own code).
  - `WA_FLIGHTBOX_VERSION` is generated by CMake from the project version, into a header of the build tree.
- **Go.**
  - The metadata argument stays `any` (`nil`, a `map[string]any` of the sub-profile types, or what `DecodeMetadataFromCBOR` returns), since Go has no wrapper type and a typed map would refuse the decoder's results.
  - `EncryptToFiles` creates each file exclusively at its final path, completes and flushes the payload file before creating the cryptainer file, then flushes that file and their directory, and removes the files it created on any error, instead of writing temporary files renamed at the end: an exclusive creation at the final path is what refuses an existing file without a race, and the cleanup gives the "no partial file" outcome of D8.
  - The command-line tool keeps its internal engine rather than calling `EncryptToFiles`, whose file logic is the same code.
  - `BuildInformation` adds Go-specific fields (`fips140_enabled`, `fips140_version`, `go_version`) to the common ones.
- **TypeScript.**
  - `CryptainerMetadata` holds WA-CBOR bytes, made by the WebAssembly module (a new export encodes a metadata builder), and is checked when it is made: decoded under the default limits, a map at the top. A map that reads as an Extended JSON keyword is therefore refused by the decoder with `DECODING_ERROR`, as in Java, instead of the former `INVALID_PROFILE` at creation; the profile's `maxCborNestingDepth` is still applied at creation.
  - The options of earlier versions (`ciphertextLocation`, `metadata`, `metadataCbor`) are refused explicitly with `INVALID_ARGUMENT` at `options.<name>`, naming their replacement, rather than ignored, so that old calls fail instead of silently making an inline cryptainer without metadata.
  - `encryptToFiles` takes `offloaded?: boolean` and `metadata?: CryptainerMetadata` parameters; `cryptainerFileName` and `normalizeCryptainerBasename` are in the main entry point (they need no Node.js module) and are re-exported by `./node`.
  - The build information uses the casing of the language: `nativeLibraryVersion`, `documentFormats`, `testSupport`.
  - In `src/testing/`, `createDeterministicEncryptor` and `deterministicRandomDraws` take a placement, `"inline"` or `"offloaded"`, then the metadata and the options.
- **Rust, and the metadata locations of the bindings.** The Rust library locates metadata errors at creation like C and Go: relative to the metadata root, a root that is not a map having no location, and, in `ErrorLocationPath`, the bytes of map keys that are not printable ASCII, and the space, `.`, `[`, `]` and backslash, written `\xNN` (the profile grammar's keys are unaffected). Java and Swift pass these locations on unchanged. The WebAssembly glue prefixes them with `metadata.`, the prefix of the faults that the TypeScript layer locates itself when a `CryptainerMetadata` is made; only the nesting depth of the profile's limits is checked at creation there, and its locations keep the Rust escaping (`metadata.odd\x20key`) rather than TypeScript's bracket notation (`metadata["odd key"]`), which the module does not know. The internal `BindingError` of `wa_flightbox_ffi` displays the common layout too, although the language layers build their own texts.
- **Java.**
  - `FileAlreadyExistsException` belongs to `java.nio.file`, which Android only has from API level 26 while the library's minimum is 24: `CryptainerFiles` builds it by reflection, and falls back to a plain `IOException` with the same message (`<path>: already exists`) below API level 26. The "existing file" scenario therefore holds on Android from API level 26 only.
  - The build information is an immutable `BuildInformation` class, named as in TypeScript and Go, parsed once from the native JSON and cached; its document formats are `DocumentFormat` values. `FlightboxTestSupport.buildInformation()` returns it too.
  - The version is a constant of `FlightboxLibrary` (`0.1.0`), read without loading the native library; a test compares it with the README's version line and the Gradle project version (skipped on Android, which lacks the README).
  - `FlightboxException` has no `: <detail>` part, the stream `IOException`s being rethrown unchanged, as in Swift.
  - The command-line tool keeps its own `Error: <context>: <description> [STATUS] at <location>` messages, a contract shared by the tools of every language, which this change does not cover.
  - The R8 test app logs the build information, and `run_android_emulator_tests.sh` checks there that the release library reports `"implementation":"java"` and `"test_support":false`.
- **Swift.**
  - `FlightboxLibrary` is a caseless enum with `version` (`"0.1.0"`, kept by hand like Java's) and `buildInformation`, read once from the native library; a field missing from the native JSON reads as empty or false instead of trapping, the JSON being a constant of the build.
  - Error texts have no `: <detail>` part: the Swift layer rethrows the errors of the caller's closures, file handles and sources unchanged instead of wrapping them.
  - `DeviceProfile.close()` is idempotent and leaves `limits` readable; a close during a creation releases the native profile when that creation ends.
- **CPython.** The deprecation period of the first implementation (an alias with a `DeprecationWarning`, made an error in tests by a `filterwarnings` entry) was replaced on 2026-12-21 by an immediate error, see D9; the `filterwarnings` entry was removed with it. A subclass that overrides `finalize()` is refused when defined, since `CryptainerStorage` and the sensors only call `finalize_cryptainer()`; the CHANGELOG says so.
