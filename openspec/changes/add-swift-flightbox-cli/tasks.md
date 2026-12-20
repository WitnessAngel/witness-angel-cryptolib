## 1. Native layer

- [ ] 1.1 Add `wa_ffi_test_check_metadata_decoding(profile, metadata_cbor, metadata_cbor_length)` to the C ABI under the `test-support` feature (design D2), and regenerate `include/wa_flightbox_ffi.h`. Verified by Rust tests on 64 levels, 65 levels, truncated bytes and null pointers, by the header freshness check, and by the `unsafe` placement check.
- [ ] 1.2 Check that release libraries are protected. Verified by `build_native_libraries.sh check-release` passing on the release slices, and failing on the test-support ones, with the new symbol among those that it reports.

## 2. Swift package and tools

- [ ] 2.1 Create `ports/bindings/swift/host_tools/` (design D1) with its three targets and test target, for macOS and Linux, and ignore its build directory. Verified by `swift build` without warnings, and by `xcodebuild -list` on `ports/bindings/swift` still showing the scheme `WAFlightbox` alone.
- [ ] 2.2 Write the shared code: argument reading, number and format parsing, output naming, reading, exclusive creation, temporary and backup files, file identity, synchronization (design D3). Verified by Swift tests on the cases of `HostToolsTest.java`, on an argument that is not valid UTF-8, and on a name with decomposed accents kept as given.
- [ ] 2.3 Write `wa_flightbox_test_driver` with `build-info` (design D4). Verified by a test of its JSON, and of status 2 for another subcommand.
- [ ] 2.4 Write `wa_flightbox_encrypt_file_cli`, following the Rust source. Verified by the checks of group 3.
- [ ] 2.5 Run `check_no_trapping_code.py` on the sources of the package. Verified by it passing.

## 3. Shared checks

- [ ] 3.1 Make the parity tests of the interop suite leave out the builds without `encrypt-cryptainer`, and name Swift in the docstrings and in the "not found" message. Verified by a test marked `without_builds`, and by a run with the Swift and Rust builds and another build, where parity is not skipped.
- [ ] 3.2 Run the interop suite on the Swift build. Verified by every output file and rejection test passing, the only skipped ones being those needing another subcommand, Windows or the C tool.
- [ ] 3.3 Parametrize the tool checks of `test_binding_outputs_decryption.py` by tool (design D5). Verified by wacryptolib decrypting the outputs of the Swift tool in both formats, offloaded and bundled, with metadata.
- [ ] 3.4 Compare the help text and usage errors of the Swift and Rust tools. Verified by a pytest check of identical outputs and statuses for each command line of the spec.

## 4. Build and CI

- [ ] 4.1 Add the build of the tools, their Swift tests, the lint and the checks of group 3 to `build_and_test_swift_bindings.sh`, as steps of their own, and adapt `tox.ini`. Verified by `WA_REQUIRE_ALL_STEPS=1 tox -e swift_flightbox` passing on macOS with no step skipped.
- [ ] 4.2 Run the same on Linux. Verified by `tox -e swift_flightbox` passing there. Stays open on a Mac.
- [ ] 4.3 Check that the job `swift-flightbox` of `ci.yml` needs no change. Verified by the job passing. Stays open while GitHub Actions is disabled.

## 5. Documentation

- [ ] 5.1 Document the tool in `ports/bindings/swift/README.md`: building, an example run, its place as a development tool. Verified by running the commands as written.
- [ ] 5.2 Update `ports/bindings/README.md` and the `CHANGELOG`. Verified by review against the final behaviour.
- [ ] 5.3 Run `openspec validate add-swift-flightbox-cli --strict`. Verified by it passing.
- [ ] 5.4 Record in `unify-flightbox-encryptor-apis` that its Swift renames (8.1) include the host tool. Verified by the note being there, or by the tool using the new names if that change was applied first.
