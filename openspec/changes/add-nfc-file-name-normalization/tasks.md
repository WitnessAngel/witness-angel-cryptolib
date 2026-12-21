# Tasks

## 1. CPython name helper

- [x] 1.1 Add a helper to `src/wacryptolib/utilities/os_utils.py` that returns the NFC form of a name, or the name unchanged when it contains lone surrogates (design D4). Verify with unit tests in `tests/test_wacryptolib_utilities.py`: an NFD `Café` becomes NFC, an NFC name is unchanged, `ﬁle²` is unchanged (not NFKC), a surrogate-escaped Latin-1 name is unchanged, and an ASCII name is unchanged.
- [x] 1.2 Add a test in `tests/test_wacryptolib_keygen.py` pinning the passphrase rule: strip, then NFKC, then UTF-8. An NFD passphrase unlocks a key protected with its NFC form, and a passphrase with `ﬁ` equals one with `fi`. Verify the test passes against the unchanged `keygen.py`.

## 2. CPython cryptainer storage

- [x] 2.1 Normalize `filename_base` in `CryptainerStorage._get_new_cryptainer_filepath()`, before suffixes are appended, so that every writer (`encrypt_file`, `enqueue_file_for_encryption`, `create_cryptainer_encryption_stream`, sensors) creates NFC names. Verify with storage tests: an NFD basename gives an NFC `*.crypt.json` (and `.payload`, and `~` temporary) name, and an existing NFD cryptainer is not renamed by listing, decrypting or deleting it.
- [x] 2.2 Compare NFC forms in the warning about a cryptainer with the same basename in another format (cryptainer-file-naming). Verify with a test where `Café.crypt` (NFD) exists and `Café` (NFC) is encrypted: the warning names the NFD file and both files remain.
- [x] 2.3 Resolve names that match no listed cryptainer exactly by NFC form, in the storage lookups by name (load, decrypt, delete, and what the CLI uses), per design D6. Verify with tests: an NFD file is found under its NFC name, the error lists both files when two files are NFC-equivalent and the name matches neither exactly (skipped where the file system can't hold both, e.g. macOS), and an absent name keeps the current error.
- [x] 2.4 Add a test, run on Linux, that a storage opened on an NFD-named directory reads and writes inside it (requirement "Paths of existing files are used as given").

## 3. CPython CLI and sensors

- [x] 3.1 In `cli.py` `encrypt`, normalize the output basename, both the `--output-basename` value and the name derived from the input file, before the suffix handling. Open the input file under its given path. Verify with CLI tests: an NFD `--output-basename`, and an NFD-named input file without `--output-basename`, both give an NFC cryptainer name, and the overwrite check uses the NFC name.
- [x] 3.2 Normalize the last component, only, of the paths given to the `--output-file` options (`cryptainer decrypt`, `cryptoconf generate-simple`, and any other CLI option that creates a file, found by auditing `cli.py`). Keep STDOUT `-` and the directory part unchanged. Verify with CLI tests for each such option.
- [x] 3.3 Normalize sensor and extension names when `sensor.py` builds record, tar member and tarfile names, after the lowercase rule for extensions. Verify with sensor tests: a sensor named `Caméra` (NFD) gives NFC tar member and cryptainer names.
- [x] 3.4 Add a test that NFD metadata given to a cryptainer is read back unchanged (requirement "Strings stored in cryptainers are not normalized").
- [x] 3.5 Add a CHANGELOG entry for the behaviour change (new names in NFC, lookups of both forms, passphrases unchanged), and verify the full Python suite passes.

## 4. C host tools

- [x] 4.1 In `ports/reimplementations/c-language/tools/wa_tool_common.c`, add a function returning the NFC form of a UTF-8 name, malloc()'d, or a copy of the name when it isn't valid UTF-8. Use `NormalizeString` on Windows, CoreFoundation on macOS, and `utf8proc_NFC` elsewhere (design D5). Document it in `wa_tool_common.h`. Verify with a tool-level unit test (NFD to NFC, NFC unchanged, invalid UTF-8 unchanged).
- [x] 4.2 Apply it in `wa_flightbox_encrypt_file_cli.c` to the output basename before `wa_tool_build_cryptainer_path()`. Verify with the C CLI tests that `Café.CRYPT` (NFD) with `--format cbor` gives `Café.crypt.cbor` (NFC).
- [x] 4.3 Link the tool targets only, in `CMakeLists.txt`: `Normaliz` on Windows, CoreFoundation on Apple, utf8proc elsewhere, found with pkg-config or `find_package` and a clear error naming the package if missing. Install `libutf8proc-dev` in the Linux C jobs of `.github/workflows/ci.yml`. Verify the MSYS2 build of both backends and a Linux (WSL) build pass, and that `nm` on the static library shows no utf8proc or normalization symbol.
- [x] 4.4 Document in the C README that the core library uses names as given and that hosts pass NFC names, and list utf8proc in the host-tool build requirements.

## 5. Rust host tools

- [x] 5.1 Add the `unicode-normalization` crate to `wa_flightbox_host_tools/Cargo.toml` (not to `wa_flightbox`), update `deny.toml` if its license list requires it, and normalize the output basename to NFC when it is valid UTF-8 (design D4). Verify with `cargo test` in `ports/reimplementations/rust` (host tool tests for NFD, NFC, and a non-UTF-8 `OsStr` on Unix), `cargo deny check`, and `cargo tree -p wa_flightbox` showing no `unicode-normalization`.
- [x] 5.2 Build the host tools for wasm32-wasip1 and verify that the TypeScript `.mjs` launcher creates an NFC name from an NFD basename.
- [x] 5.3 Document in the Rust README that the core crate uses names as given.

## 6. Go host tools

- [x] 6.1 Add `golang.org/x/text` to `go.mod`, and normalize the output basename in `internal/hosttools` with `norm.NFC.String` when `utf8.ValidString` holds. Verify with Go unit tests (NFD, NFC, invalid UTF-8) and `build_and_test_go.sh`.

## 7. Bindings: Java, Swift, TypeScript

- [x] 7.1 Java: normalize the basename in `CryptainerFiles.java` and in `flightbox-host-tools` (`FlightboxEncryptFileCli` / `HostTools`) with `java.text.Normalizer`, NFC. Verify with JUnit tests in `flightbox` and `flightbox-host-tools` (NFD to NFC, directory unchanged) through `build_and_test_java_bindings.sh`.
- [x] 7.2 Swift: normalize the basename in `Sources/WAFlightbox/CryptainerFiles.swift` and in the `host_tools` CLI with `precomposedStringWithCanonicalMapping`. Verify with Swift tests on macOS and Linux through `build_and_test_swift_bindings.sh`. Verified on Linux; the macOS run is still to be done (see design.md).
- [x] 7.3 TypeScript: normalize the basename in `src/node_files.ts` with `normalize("NFC")`. Verify with the Node.js tests of the package.
- [x] 7.4 Update the binding READMEs where the naming rules are described.

## 8. Specifications and cross-port checks

- [x] 8.1 Add the NFC rule to `docs/flightbox_specifications/flightbox_cli_specification.md` (§2 common conventions, §3 naming, and in §7 the note that the JVM and Swift repair invalid UTF-8 before the tools see it). Add it to the naming rules of `flightbox_encryptor_specification.md` (sections 7.3, 9 and 11.1 rule 14). Verify each rule there matches the spec of this change.
- [x] 8.2 Add an interop case in `ports/reimplementations/c-language/tests/interop/` that runs every available encrypt tool (C both backends, Rust, Rust WASI via Node.js, Go, Java, Swift) and `wacryptolib encrypt`. It uses NFD basenames covering Latin (`Café`), Vietnamese (`Tiếng Việt`) and Hangul (`한국어` as conjoining jamo), and asserts byte-identical NFC file names. Remove the NFC workaround of `test_c_flightbox_cli_files.py` if every tool now creates NFC names. Verify the interop suite passes with `WA_FLIGHTBOX_C_BUILD_DIR` listing all builds.
- [x] 8.3 Run `openspec validate add-nfc-file-name-normalization --strict` and verify it passes.

## Workflow follow-up

- Sync the delta spec to `openspec/specs/file-name-unicode-normalization/` and archive the change after review.
