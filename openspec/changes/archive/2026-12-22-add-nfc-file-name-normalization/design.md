# Design

## Context

See proposal.md for the motivation. Current state, verified on the base of this change:

- CPython normalizes passphrases only: `keygen.py` strips them and applies NFKC. `os_utils.is_file_basename()` is a pure string check. `CryptainerStorage._get_new_cryptainer_filepath()`, `cli.py` (`encrypt` output basename, `cryptainer decrypt` and `cryptoconf` output files) and `sensor.py` (record, tarfile and tar member names) all use names as received.
- Flightbox host tools: the C tools (`tools/wa_tool_common.c`, `wa_tool_build_cryptainer_path`), the Rust `wa_flightbox_host_tools` crate (also built for wasm32-wasip1 and launched by the TypeScript `.mjs` tools), Go `internal/hosttools`, the Java and Swift tools, and the file helpers of the TypeScript (Node.js), Java and Swift bindings. All strip a trailing cryptainer suffix in any ASCII letter case and append the lowercase one, without touching the rest of the basename.
- The C and Rust core libraries have no basename helper; only their host tools build names.
- The only NFC call in the repository is in the interop test `test_c_flightbox_cli_files.py`, which works around NFD names created by the JVM on macOS.

## Goals / Non-Goals

**Goals:**
- One rule for every component that creates names: NFC of the variable part, then the existing suffix rules.
- Byte-identical file names from all host tools for the same arguments, checked by the interop suite.
- No change to cryptainer bytes, the test-driver protocol, or the build size of embedded core libraries.

**Non-Goals:**
- Renaming existing files, or migrating NFD storages.
- Normalizing metadata, cryptoconf strings or keystore contents.
- Unicode case folding of names. Suffix matching stays ASCII-case-insensitive, as specified by cryptainer-file-naming.
- Rejecting names on Windows-forbidden characters or reserved names (a separate concern).
- Detecting NFC-equivalent siblings in the overwrite checks of the CLIs (see Risks).

## Decisions

### D1. NFC, not NFKC, NFD or "leave as is"
NFC is the form produced by Windows, Linux tools and most input methods. RFC 5198, PRECIS (RFC 8264) and W3C recommend it for interchange. Converting to NFC never changes how a name reads.
- NFKC was rejected for names. It folds compatibility characters (`ﬁ`→`fi`, `²`→`2`, full-width forms, circled digits), so a file would be stored under a name the user never typed. It stays the passphrase form, where equal key derivation matters more than how the string reads.
- NFD was rejected: it is the minority form and makes every name longer.
- Leaving names as given is the status quo the proposal fixes.

### D2. Normalize what is created, never what is opened
Linux and other byte-comparing file systems can't open an NFD-named file under its NFC spelling. So only the strings that become new names are normalized: basenames, output basenames, names derived from input file names, and the last component of output paths. Input paths, existing directories and the directory part of output paths are used as given. Normalizing only the last component keeps `--output-file` working inside an existing NFD directory.

### D3. Order of operations
The variable part is normalized first. Then the existing rules apply: the ASCII-case-insensitive cryptainer suffix is stripped, and the lowercase suffix of the format plus `.payload` are appended. The suffixes are ASCII, so their matching is unaffected. Normalizing first means a combining mark can never be split from its base character by suffix handling.

### D4. Undecodable names are passed through
Normalization is skipped as a whole, without error, when the name is not valid Unicode:
- CPython: names containing lone surrogates, from surrogate escapes on POSIX or unpaired UTF-16 on Windows.
- C and Go: names that are not valid UTF-8.
- Rust: an `OsStr` that isn't valid UTF-8.

Partial normalization around invalid bytes was rejected. Its output would depend on each library's handling of invalid sequences, and identical names across ports would no longer be guaranteed.

### D5. Implementation per platform

| Component | NFC implementation | Notes |
|---|---|---|
| CPython | `unicodedata.normalize("NFC", …)` | One helper, e.g. `normalize_created_file_name()`, in `utilities/os_utils.py`, used by storage, CLI and sensors |
| C host tools, Windows | `NormalizeString(NormalizationC, …)` (normaliz.dll, `Normaliz.lib`) | Applied after `wa_tool_get_utf8_arguments()`, on UTF-16 |
| C host tools, macOS | `CFStringCreateMutableCopy` + `CFStringNormalize(…, kCFStringNormalizationFormC)` | Link CoreFoundation for the tools only |
| C host tools, other POSIX | utf8proc (`utf8proc_NFC`), MIT license | Found by CMake (pkg-config or `find_package`) for the tool targets only; the library targets don't link it |
| Rust host tools (native and wasm32-wasip1) | `unicode-normalization` crate, `.nfc()` | Dependency of `wa_flightbox_host_tools` only, never of `wa_flightbox` |
| Go host tools | `golang.org/x/text/unicode/norm`, `norm.NFC.String`, after `utf8.ValidString` | New `golang.org/x/text` requirement, same family as `x/crypto` and `x/sys` |
| Java tools and helper | `java.text.Normalizer.normalize(s, Normalizer.Form.NFC)` | Also on Android |
| Swift tools and helper | `String.precomposedStringWithCanonicalMapping` (Foundation) | macOS and Linux Foundation |
| TypeScript Node.js helper | `String.prototype.normalize("NFC")` | The `.mjs` CLI launchers run the Rust WASI tools, which normalize themselves |

The C core library stays free of Unicode code, consistent with the build-size audit `docs/audits/flightbox_tree_shaking_and_build_size.md`. Embedded callers generate ASCII names in practice. A hand-written NFC in the C tools was rejected because it would mean maintaining generated Unicode tables in this repository. utf8proc is packaged by every major Linux distribution and by Homebrew. Vendoring its sources under `third_party/` was also rejected, because it would put a third-party copy to update in the repository. It would only change the CMake lookup if a target system lacks a package.

### D6. Storage name resolution in CPython
Lookups by name (`load_cryptainer_from_storage`, decrypt, delete, and the CLI commands built on them) keep their fast path: an exact match among listed names. Only when there is no exact match, the storage compares the NFC form of the requested name with the NFC forms of the listed names. One match is used under its actual file name. Several matches raise an error that lists them. No match keeps the current error. The same-basename warning of cryptainer-file-naming compares NFC forms. Listing itself is unchanged and returns actual names.

### D7. Sensors
Sensor and extension names are normalized when record, tar member and tarfile names are built. This comes after the lowercase rule of lowercase-file-naming for extensions, and sensor names keep their letter case. Tar member names are normalized because they become file names when a decrypted tarfile is extracted.

### D8. Specification and documentation
The rule goes into §2 (common conventions) and §3 (naming) of `docs/flightbox_specifications/flightbox_cli_specification.md`, and into the naming rules of `flightbox_encryptor_specification.md`, sections 7.3, 9 and 11.1 rule 14. The README of each core library states that names are used as given (requirement "Embedded core libraries use names as given").

## Risks / Trade-offs

- **NFD siblings are not detected by overwrite checks.** On byte-comparing file systems, an existing NFD sibling of a new NFC name is not detected by the overwrite checks of the CLIs, so both files can exist. → New names are always NFC, so this only concerns legacy or copied files. The CPython storage warns (D6). APFS and HFS+ already resolve the two forms to one file.
- **Unicode versions differ.** Each platform's normalizer implements its own Unicode version. → The Unicode normalization stability policy guarantees identical NFC results for characters assigned in both versions, and new precomposed characters are composition-excluded. Differences can only involve characters unassigned in the older version, which file names practically never contain. The interop suite pins a set of common European, Vietnamese and Hangul cases.
- **Java and Swift can't see undecodable names.** The JVM on Linux and Swift's `CommandLine.arguments` repair invalid UTF-8 (U+FFFD) before the tool sees it, so D4 can't apply there. → Unchanged from today. Documented as a port difference in §7 of the CLI spec.
- **New Linux build dependency for the C tools (utf8proc).** → It concerns the host tools only. CMake fails with a clear message naming the package, and the library and the embedded builds are unaffected.
- **Behaviour change for NFD callers.** A caller that passes an NFD basename and then looks for the file under that exact NFD name on Linux won't find it. → Changelog entry. Within CPython, storage lookups resolve both forms (D6).

## Migration Plan

No data migration: existing files keep their names, and lookups find them (D6). Roll out CPython first, then the host tools and helpers, with the interop case added once all tools normalize. Rollback is reverting the commits; names written in NFC in the meantime stay valid for every version, since NFC names were always accepted.

## Implementation notes

Adaptations made during implementation, consistent with the spec:

- **CPython helper.** It is `get_nfc_file_name()` in `utilities/os_utils.py`, exported by `wacryptolib.utilities`. It is used both to build names and to compare them.
- **Storage fast path (D6).** "Exact match" is the existing-file check of the filesystem (`os.path.lexists`), as before this change, not a comparison with the listed names. So case-insensitive filesystems keep resolving other letter cases, and APFS keeps resolving both forms itself. The NFC comparison over the listing (finished and unfinished cryptainers) only runs when that check fails. Ambiguous lookups raise the new `AmbiguousCryptainerNameError` (an `ExistenceError`), which the `cryptainer validate`, `summarize`, `delete` and `decrypt` commands report as usage or command errors.
- **Same-basename warning (D6).** The storage directory is scanned once per new cryptainer and the NFC forms of the entries are compared. The previous existence check is kept for names that the filesystem matches in another letter case. The warning names the actual file.
- **CLI audit (task 3.2).** The CLI options that create files are `cryptainer decrypt --output-file` (and its default name, derived from the cryptainer name), `cryptoconf generate-simple --output-file`, and `convert-format --output` (and its default targets, derived from the source name). Each gets its last component in NFC. `authenticator create AUTHENTICATOR_DIR` creates a directory, which is not a file name created from a basename. It is left as given, because later commands designate that directory with the path as typed.
- **Basenames with directories (host tools).** The C, Rust, Go, Java and Swift tools accept an `-o` value or an `INPUT_FILE` with directories (CLI specification section 3.3). Per requirement "Paths of existing files are used as given", only the last component is converted to NFC: the part after the last `/`, or after the last `/` or `\` on Windows. Directories are kept as given.
- **utf8proc call (task 4.1).** The C tools call `utf8proc_map()` with `UTF8PROC_STABLE | UTF8PROC_COMPOSE`, which is what `utf8proc_NFC()` does. `utf8proc_map()` is used because its negative result tells invalid UTF-8 (the name is kept as given) apart from out of memory (an error), where `utf8proc_NFC()` returns NULL for both. On Windows, `NormalizeString()` works on UTF-16, so the name goes through `MultiByteToWideChar()` and `WideCharToMultiByte()` with their invalid-character flags, and invalid UTF-8 is kept as given there too.
- **C CLI check (task 4.2).** Besides the tool-level unit test, `test_output_names_in_nfc` of the interop suite (`test_c_flightbox_cli_files.py`) runs the encryption tools with `Café.CRYPT` in NFD under `-o`, and with an NFD input name and no `-o`, and checks the printed and listed names. It covers each implementation as its tools gain the conversion, and the cross-port case of task 8.2 extends it.
- **Non-UTF-8 arguments of the Rust and Go tools (tasks 5.1, 6.1).** Both tools already refuse arguments that are not valid Unicode, with a usage error (exit status 2), so their basenames are always valid UTF-8 and the Rust helper takes a `&str`. The non-UTF-8 `OsStr` test of task 5.1 therefore checks, on Unix, that such a basename is refused before any output is created, so it is never converted. The Go helper still keeps invalid UTF-8 as given, which its unit test checks.
- **WASI build (task 5.2).** `test_output_names_in_nfc` of the interop suite runs the wasm32-wasip1 build through its `.mjs` launcher under Node.js, like the native tools.
- **Java (task 7.1).** `CryptainerFiles.cryptainerFileName` converts the basename, so `encryptToFiles` and the public naming function agree. Java strings may hold unpaired surrogates, and a name holding one is used as given. The JVM of macOS still creates files under NFD names whatever it is given, so the listing checks on macOS compare NFC forms. On Windows, the java launcher turns arguments outside the ANSI code page (U+0301 among them) into `?`, so the interop check of the Java tool is skipped there, as `test_non_ascii_paths` already is. Its JUnit tests cover the naming.
- **Swift file names (task 7.2).** `CryptainerFiles` opened its files through `withUnsafeFileSystemRepresentation`, which gives decomposed names on Apple systems and would undo the conversion there, so it now passes the UTF-8 bytes of the path (`withCString`). Swift `String` equality is canonical equivalence, so the Swift tests compare UTF-8 bytes, and the directory test reads the names back with `readdir`. The host tool splits its output basename at the last `/` and converts only the last component, as the other tools do. The Swift tests and the interop suite ran here on Linux (WSL, Swift 6.4.3); the macOS run of `build_and_test_swift_bindings.sh` could not run on this Windows machine and remains to be done.
- **TypeScript (task 7.3).** JavaScript strings may hold unpaired surrogates, which `normalize("NFC")` keeps without error, so the Node.js helper uses a basename holding one as given, as the Java helper does (D4). Its Vitest tests ran under Node.js 26 and 22 with `build_and_test_typescript_bindings.sh`; the only failing step of that script here, `native_verdicts` of the wasm-bindgen-test suites (150 device profile samples instead of the 146 it expects), comes from the samples added by earlier commits, not from this change.
- **READMEs (task 7.4).** The README of each binding was updated in the commit of that binding: Java and Swift with their helpers and host tools, TypeScript with its Node.js helper.
- **Cross-port check (task 8.2).** `test_output_names_identical_across_ports` of `test_c_flightbox_cli_files.py` runs, per build and document format, the encryption tool with NFD output basenames (`Café`, `Tiếng Việt`, and `한국어` as conjoining jamo, with a `.CRYPT` suffix), and compares the bytes of the created names with the NFC names, and with those that `wacryptolib encrypt` creates in its storage. Each build is compared with the same expected bytes, so all of them create identical names. The macOS workaround is kept, but now applies to the Java builds only: the JVM of macOS creates files under NFD names whatever it is given, so `_list_created_files()` compares the names of the Java tools in NFC there, while every other tool is checked on its exact names. The set of implementations converting names, used while the ports were converted one by one, is removed, since all of them now do. The Java tool cannot take these names on Windows (its launcher turns them into `?`), so this test is skipped for Java there; it runs for Java on POSIX systems, which was not run here (no Linux build of the Java host tools on this machine), and the JUnit tests cover the naming of the Java tool.
