## Why

The C, Rust, Go and Java trees each have the command-line tool `wa_flightbox_encrypt_file_cli`, which encrypts a file with a device profile, and the TypeScript tree runs the WebAssembly build of the Rust one. They share their arguments, messages, exit statuses and file rules, and one pytest suite checks them all. Swift has no such tool: its layer can only be tried by writing a Swift program, and its tests never go through that suite, notably its 126 rejected device profiles and its metadata errors.

## What Changes

- Add a Swift `wa_flightbox_encrypt_file_cli`, for macOS and Linux, over the public API of `WAFlightbox`. It has the options, help text, messages, exit statuses, output names and file rules of the Rust and Java tools.
- Put it in a Swift package of its own, `ports/bindings/swift/host_tools/`. The `WAFlightbox` package, its products and its Xcode scheme do not change, and apps never receive the tool.
- Add a small `wa_flightbox_test_driver` next to it, offering `build-info` only: the suite identifies a build by it.
- Add one test-support function to the C ABI, `wa_ffi_test_check_metadata_decoding`, which the JNI side already has. The tool needs it to tell "invalid metadata" from "cryptainer creation failed", as the other tools do. It is absent from release libraries.
- Run the shared suite on the Swift tool, and have wacryptolib decrypt its outputs, in `tox -e swift_flightbox` and so in the existing CI job.

Nothing changes for existing users: no public Swift name, wire format or other tool is modified.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `swift-flightbox-bindings`: new requirements for the host tool, its package, and its place in the shared suite. This capability becomes a main spec when `add-java-swift-flightbox-bindings` is archived, so this change is archived after it.
- `rust-flightbox-ffi`: new requirement for the metadata check of test builds. Same archiving order.

## Impact

- New: `ports/bindings/swift/host_tools/` (package, two executables, shared code, tests).
- `ports/bindings/native_rust_ffi/`: the C ABI edge, its tests, the regenerated header.
- `ports/bindings/swift/`: `build_and_test_swift_bindings.sh`, `README.md`, `.gitignore`. The trap lint also covers the tool.
- `ports/reimplementations/c-language/tests/interop/`: the parity tests leave out builds without `encrypt-cryptainer`; docstrings name Swift.
- `ports/bindings/tests/test_binding_outputs_decryption.py`: also checks outputs of the Swift tool.
- `tox.ini`, `ports/bindings/README.md`, `CHANGELOG`. The commands of `ci.yml` stay the same.
- No new dependency: arguments are parsed by hand, as in the other tools.
- Ordering with `unify-flightbox-encryptor-apis`, which renames `finish()` and `normalizedBasename`: whichever is applied second updates the two calls in the tool.

Out of scope:
- the other driver subcommands (`load-profile`, `encrypt-cryptainer`, `batch`) and so the byte-for-byte parity tests, which the golden cases already cover for Swift;
- Windows and iOS builds of the tool;
- a decryption command, which no flightbox port has;
- distribution of a signed or notarized binary.
