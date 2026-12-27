## Context

See proposal.md for the findings. The state of the code at commit f9ed6cef:

- `CryptainerFiles.encryptToFiles` (`ports/bindings/swift/Sources/WAFlightbox/CryptainerFiles.swift:102-170`) normalizes the basename with `normalizedCryptainerBasename` (NFC, then one typed suffix stripped on the UTF-8 bytes, folding ASCII letters only), then refuses an empty stem, `.`, `..`, and a stem for which `contains("/")` or `contains("\0")` is true. `String.contains(_:)` with a `String` argument matches whole `Character`s, so a `/` or a NUL followed by a combining mark (Unicode `Grapheme_Extend`) is not found. NFC does not compose `/` + U+0301. The file paths are then joined as strings (`fileURL(path:)`, `CryptainerFiles.swift:340-349`) and given to the system as UTF-8 bytes, where the `/` is a separator. A NUL cannot reach the system: the URL fallback turns it into `%00`, a different name from the one asked.
- The host tool is not affected: `outputStem` (`host_tools/Sources/FlightboxHostTools/HostTools.swift:73-87`) splits the `-o` value at the last `/` byte and refuses a trailing `\`; the arguments cannot hold a NUL.
- `ports/bindings/native_rust_ffi/Cargo.lock` locks the three serde crates at 1.0.229. `compare_locked_crate_versions.py` and `cargo deny --all-features check` run in CI only (`.github/workflows/ci.yml:209-210`). `build_and_test_swift_bindings.sh` builds the native libraries with `cargo build --locked` (step 2) and runs the trap lint and the retired API names check with `$PYTHON` (step 3), so Python 3.11 (needed by the comparison, for `tomllib`) is already required there.
- `audit_required_reason_apis.py` takes `--nm` (required) and the static libraries, reads their undefined symbols, and searches the Swift sources for the Foundation names of each category (`names`), not for the C functions (`symbols`). It is run by hand on macOS (README "Privacy manifest"). `pathIsTaken` (`CryptainerFiles.swift:263-268`) calls `lstat`, in the file timestamp category, which the manifest declares with reason C617.1.

## Goals / Non-Goals

**Goals:**
- `encryptToFiles` refuses every basename that would name a file outside the given directory, or a name other than the one asked, as the Java, Go and TypeScript helpers do.
- The FFI crate builds with the dependency versions the Rust workspace is tested with, and a local Swift build catches a drift.
- The privacy audit sees a C required-reason function called from Swift, and the documents say what the Swift layer calls.
- The Swift spec lists the `.flightbox` suffix that the code strips; the README and a doc comment say what the code does.

**Non-Goals:**
- Refusing other characters in basenames (`\`, `:` on Windows): the Swift binding has no Windows build, and the other helpers refuse `\` only where it is a separator.
- Changing the reasons declared by the privacy manifest (arbitration C of the report), the error text (D), or the commit primitive on Apple systems (E).
- Running `cargo deny` from the Swift build script: it needs `cargo-deny`, which the script does not require today; the CI job keeps running it.

## Decisions

### D1. Byte test of the stem

The guard tests `stem.utf8.contains(UInt8(ascii: "/"))` and `stem.utf8.contains(0)` instead of `stem.contains("/")` and `stem.contains("\0")`. The empty, `.` and `..` tests stay on the `String`: `"."` + U+0301 is not `.` byte for byte either, and names a regular file in the given directory, which is harmless. In UTF-8, the bytes `0x2F` and `0x00` never occur inside the encoding of another scalar, so the byte test refuses exactly the stems holding the scalars U+002F or U+0000, whatever follows them. The refusal comes before any file is created, with `FlightboxError(status: .invalidArgument, location: "basename")`, as today.

Alternative considered: test `stem.unicodeScalars.contains("/")`. Equivalent; rejected because the file names are built from the UTF-8 bytes, so testing the same bytes states the rule where it applies.

### D2. Lockfile bump and local comparison

In `ports/bindings/native_rust_ffi`, `cargo update -p serde --precise 1.0.230` moves `serde`, and `serde_core` and `serde_derive` follow (if not, `cargo update -p serde_core --precise 1.0.230 -p serde_derive --precise 1.0.230`). No other crate may change: the diff of `Cargo.lock` is checked to touch these three entries only. Step 2 of `build_and_test_swift_bindings.sh` then runs `"$PYTHON" -I "$REPOSITORY_DIR/ports/bindings/scripts/compare_locked_crate_versions.py" "$RUST_FFI_DIR/Cargo.lock"` before the cargo builds, failing the script on a difference. The Java build script could do the same; that is left to the Java binding, whose script this change does not touch.

Alternative considered: bump the Rust workspace down to 1.0.229. Rejected: the release is yanked, and `cargo deny` refuses it.

### D3. Audit of C functions called from Swift

`find_name_hits()` of `audit_required_reason_apis.py` also searches each Swift source for the `symbols` of each category as calls with at least one argument (`\b<name>\s*\((?!\s*\))`), reporting `<file>:<name>`. A new option `--sources-only` skips the libraries (and makes `--nm` optional): it fails only when a category found in the sources is not declared, since the categories found in the libraries cannot be seen then. A new option `--self-test` checks, on generated Swift snippets, that `lstat(path, &information)` is found in the file timestamp category, that `UserDefaults` is found, and that `lstatSomething(path)` and `var information = stat()` are not reported (`stat()` with no argument is the initializer of the C structure, not a call of the function `stat`). The Swift build script runs the self-test and `--sources-only` on `Sources/` in step 3, on every host.

Alternative considered: add `lstat` to the `names` list. Rejected: it would match the word anywhere, and leaves the other C functions out.

### D4. Spec and documentation

- `swift-flightbox-bindings` gets three ADDED requirements: the byte-level basename refusal, the `.flightbox` suffix stripped by the helper and the tool (as the C and Go changes do, rather than rewriting the two existing requirements), and the source audit. The existing requirements are not modified.
- `PrivacyInfo.xcprivacy` comment: the Swift layer calls `lstat` (file timestamp category) in the file helper, to refuse taken names before writing a flightbox file; C617.1 is kept.
- Swift README, section "Privacy manifest": the same sentence replaces "the file helper uses `open`, `FileHandle` and `FileManager.removeItem`", and the method names the source scan of C functions and `--sources-only`.
- Swift README, section "Command-line tool": line 283 says that a forced flightbox file keeps the permission bits of the regular file it replaces, as in C, and that the cryptainer formats are created with `0666` narrowed by the umask without keeping those of a replaced file (CLI specification §7); line 247 says that the file rules are those of the C tool apart from the Swift rows of §7.
- `linkFile` doc comment: "Give the file at `sourcePath` the other name `destinationPath` too".
- CHANGELOG, Development section: the basename refusal of the Swift helper, and the serde lock of the FFI crate.

### D5. Tests

- `CryptainerFilesTests.basenamesThatAreNotFileNamesAreRefused` gets `"../\u{301}clip"`, `"sub/\u{301}clip"` and `"nul\u{0}\u{301}byte"`, for the offloaded and flightbox layouts, the directory staying empty and its parent unchanged. It fails today (the first is written in the parent directory).
- A new case in the same suite: `"Cafe\u{301}"` is accepted and gives `Café.crypt.json` (NFC), so that the byte test does not refuse combining marks elsewhere. It passes today.
- The audit self-test (D3), run by the Swift build script.
- The tool run with `-o clip.FLIGHTBOX --format cbor` in the interop suite (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`), for every build: added by task 1.2 of `fix-c-port-windows-sibling-names-and-suffix-spec`, or by this change if that one has not landed. It passes today for Swift (probe 3 of the report).
- The lockfile comparison in the Swift build script (D2) fails before the bump and passes after it.

## Risks / Trade-offs

- [An app passed basenames holding `/` + a combining mark on purpose, to write into a subdirectory] → Such names now throw the invalid-argument error. The API documents that the basename is a file name in the given directory; no other helper accepts them.
- [The serde bump changes the native library] → serde 1.0.230 is the version the Rust workspace and the TypeScript binding already test; the C ABI tests, the Swift tests and the golden cases are run after the bump.
- [The source scan reports a false call, such as a Swift method named `stat(`] → The self-test pins the cases known today; a false hit fails the build with the file and name, and the regular expression can then be narrowed.
