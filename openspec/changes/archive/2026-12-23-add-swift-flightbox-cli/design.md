## Context

`wa_flightbox_encrypt_file_cli` exists in C, Rust, Go and Java with one contract. The Rust source (`wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs`) is its clearest statement, and the Java tool is already a port of it over a binding. The interoperability suite (`ports/reimplementations/c-language/tests/interop`) tests any build directory holding the tool and a `wa_flightbox_test_driver`.

Checked on 2026-12-20, on macOS 27.3 with Xcode 27.3, in scratch copies:
- a second Swift package depending on `WAFlightbox` by path builds and runs, and can import the C module `CWAFlightboxFFI` with the test-support declarations;
- an executable target added to the `WAFlightbox` package adds the Xcode schemes `tool` and `WAFlightbox-Package` next to `WAFlightbox`;
- over the suite's 15 metadata cases, the creation of a Swift encryptor gives the status that the Rust tool prints, always with an empty location. The status alone does not tell which step failed: 64 and 65 levels both give `WA_STATUS_NESTING_TOO_DEEP`, under two different messages of the Rust tool.

## Goals / Non-Goals

**Goals:** a tool interchangeable with the others on macOS and Linux, proven by the shared suite; no effect on apps using `WAFlightbox`.

**Non-Goals:** a tool for end users (that is wacryptolib's `flightbox`); a full test driver; Windows.

## Decisions

### D1. A separate package, `ports/bindings/swift/host_tools/`

It depends on `WAFlightbox` by path, and has:
- a library target `FlightboxHostTools`, with the parsing, naming and file code, so that tests can reach it;
- the executables `wa_flightbox_encrypt_file_cli` and `wa_flightbox_test_driver`, of a few lines each;
- a test target.

Alternative: targets in the existing package. Rejected: apps would see the executables, and the build would gain schemes beside the one that the iOS tests use.

### D2. Built over the test-support library, as the Java tools are

The tool calls `wa_ffi_test_check_metadata_decoding` before creating the encryptor, for the reason given in Context. The function is the C twin of the JNI `check_metadata_decoding`, over the same `decode_metadata`. The existing release check must refuse it, by its `wa_ffi_test_` prefix.

Encryption itself uses the public API only, and the randomness of the operating system. The deterministic generator is never called.

Alternatives:
- Guess the step from the status: wrong for the nesting case.
- Add a public validation function to the Swift API: an API addition for the sake of one message, just before `unify-flightbox-encryptor-apis` fixes the common API.

### D3. File rules written in the tool, with POSIX calls

A native profile of its own is loaded for the check of D2, the handle of a `DeviceProfile` being internal to `WAFlightbox`. `CryptainerFiles.normalizedBasename` is reused for the names; `CryptainerFiles.encryptToFiles` is not used: it has no forced replacement, and it creates the payload file before the encryptor, whereas the tool creates nothing for refused metadata. Design D14 of `add-java-swift-flightbox-bindings` already leaves these extra rules to host tools. The code follows the Rust functions one for one (`CliOutput`, `commit_outputs`, `move_file_aside`), with the same temporary names (`.tmp-NNN`, `.old-NNN`).

Points specific to Swift:
- Paths go to `open`, `stat`, `rename` and `unlink` as the UTF-8 bytes given. `FileManager` and `URL` may normalize Unicode names.
- Arguments are read from `CommandLine.unsafeArgv` and validated. `CommandLine.arguments` silently repairs invalid UTF-8, which would lead to another file.
- Files are compared by device and inode numbers.
- "Written to the storage device" is `F_FULLFSYNC` on macOS, as in Rust's `sync_all`, with `fsync` as the fallback where a file system refuses it; `fsync` on Linux.
- Reads are repeated until the chunk is full, and on `EINTR`. A directory given as input opens, then fails at the first read, as in Rust.
- The chunk buffer, up to 1 GiB, is allocated with `malloc`, whose failure can be reported, unlike that of a Swift array.

Like the Rust and Java tools, and unlike the C one, the tool does not give the permissions of a replaced file to its replacement.

### D4. A driver with `build-info` only

The suite reads the implementation, backend and formats of a build from its driver. The Swift one prints them from `wa_ffi_build_information()` and lists `build-info` as its only subcommand, so the existing skip rule applies to the rest. An unknown subcommand prints the usage and exits with status 2.

`test_c_flightbox_backend_parity.py` needs a change: it calls `encrypt-cryptainer` on every build listed, so one build without it would skip the comparison of all the others. It will leave such builds out.

Alternative: the complete driver of the Java tools. It would add the byte parity on more profiles than the golden cases. Left for a later change, since it is not part of a command-line tool for files.

### D5. Tests

- **Shared suite**, on the Swift build: output files, rejections.
- **Decryption by wacryptolib**: the part of `test_binding_outputs_decryption.py` that runs the Rust tool is parametrized by tool, the Swift one being given by `WA_SWIFT_ENCRYPT_FILE_CLI`. It is skipped without the variable, even with `WA_REQUIRE_ALL_STEPS=1`, so that the Java and TypeScript environments do not need a Swift tool; the Swift build script always gives it.
- **Comparison with the Rust tool** of the help text and usage errors, byte for byte, in the same file: the suite does not compare them.
- **Swift unit tests** for naming, number parsing, invalid UTF-8 and names kept byte for byte.

`build_and_test_swift_bindings.sh` builds the tools after the Swift tests and runs these checks, so tox and CI need no other step.

## Risks / Trade-offs

- [A fifth copy of the file rules can drift from the others] → the shared suite runs on all of them, and the help text is compared with the Rust tool.
- [The tool is linked to a test build of the library] → same choice as Java. The README says that it is a development and test tool, not one to distribute.
- [`unify-flightbox-encryptor-apis` renames `finish()` and `normalizedBasename`] → two calls to update; task 5.4 records it.
- [Linux cannot be checked on the Mac itself] → a task of its own, run in an arm64 Linux virtual machine.
- [`ci.yml` has never run, GitHub Actions being disabled] → the local tox run is the evidence for now.

## Migration Plan

Additions only. Rollback is deleting `host_tools/`, the test function and the build steps.

## Open Questions

None blocking. The complete driver of D4 can follow if the byte parity is wanted.
