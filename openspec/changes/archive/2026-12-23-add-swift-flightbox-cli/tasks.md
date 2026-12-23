## 1. Native layer

- [x] 1.1 Add `wa_ffi_test_check_metadata_decoding(profile, metadata_cbor, metadata_cbor_length)` to the C ABI under the `test-support` feature (design D2), and regenerate `include/wa_flightbox_ffi.h`. Verified by Rust tests on 64 levels, 65 levels, truncated bytes and null pointers, by the header freshness check, and by the `unsafe` placement check.
- [x] 1.2 Check that release libraries are protected. Verified by `build_native_libraries.sh check-release` passing on the release slices, and failing on the test-support ones, with the new symbol among those that it reports.

## 2. Swift package and tools

- [x] 2.1 Create `ports/bindings/swift/host_tools/` (design D1) with its three targets and test target, for macOS and Linux, and ignore its build directory. Verified by `swift build` without warnings, and by `xcodebuild -list` on `ports/bindings/swift` still showing the scheme `WAFlightbox` alone.
- [x] 2.2 Write the shared code: argument reading, number and format parsing, output naming, reading, exclusive creation, temporary and backup files, file identity, synchronization (design D3). Verified by Swift tests on the cases of `HostToolsTest.java`, on an argument that is not valid UTF-8, and on a name with decomposed accents kept as given.
- [x] 2.3 Write `wa_flightbox_test_driver` with `build-info` (design D4). Verified by a test of its JSON, and of status 2 for another subcommand.
- [x] 2.4 Write `wa_flightbox_encrypt_file_cli`, following the Rust source. Verified by the checks of group 3.
- [x] 2.5 Run `check_no_trapping_code.py` on the sources of the package. Verified by it passing.

## 3. Shared checks

- [x] 3.1 Make the parity tests of the interop suite leave out the builds without `encrypt-cryptainer`, and name Swift in the docstrings and in the "not found" message. Verified by a test marked `without_builds`, and by a run with the Swift and Rust builds and another build, where parity is not skipped.
  - _2026-12-20, macOS 27.3 (arm64), Xcode 27.3: done except the run with a third build, CMake, Go and a JDK being absent. The marked test passes, and the parity tests are not skipped with the Swift build, the Rust build and a stand-in (the Rust tools reporting another name): 24 passed, 2 skipped for the Swift build alone. Left: the same with a C, Go or Java build._
  - _2026-12-22, Linux (WSL Ubuntu 24.04), on dev: run with the Swift tools, the Rust tools (debug) and the Go host tools (Go 1.27.5): `test_flightbox_file_interop.py` and the support module give 231 passed, 7 skipped (5 for the Swift build, which has no `encrypt-cryptainer` driver subcommand, 2 for batch files run on Windows only); the 180 parity cases are run, not skipped, the Swift build being left out._
- [x] 3.2 Run the interop suite on the Swift build. Verified by every output file and rejection test passing, the only skipped ones being those needing another subcommand, Windows or the C tool.
  - _2026-12-20, macOS 27.3 (arm64), Xcode 27.3: 252 passed, 396 skipped, for another driver subcommand, parity, Windows or the C tool._
- [x] 3.3 Parametrize the tool checks of `test_binding_outputs_decryption.py` by tool (design D5). Verified by wacryptolib decrypting the outputs of the Swift tool in both formats, offloaded and bundled, with metadata.
- [x] 3.4 Compare the help text and usage errors of the Swift and Rust tools. Verified by a pytest check of identical outputs and statuses for each command line of the spec.
  - _2026-12-20, macOS 27.3 (arm64), Xcode 27.3: 21 command lines, refused files included, give identical outputs and statuses._

## 4. Build and CI

- [x] 4.1 Add the build of the tools, their Swift tests, the lint and the checks of group 3 to `build_and_test_swift_bindings.sh`, as steps of their own, and adapt `tox.ini`. Verified by `WA_REQUIRE_ALL_STEPS=1 tox -e swift_flightbox` passing on macOS with no step skipped.
  - _2026-12-20, macOS 27.3 (arm64), Xcode 27.3: 14 steps run, 0 skipped, 0 failed._
- [x] 4.2 Run the same on Linux. Verified by `tox -e swift_flightbox` passing there. Stays open on a Mac.
  - _2026-12-20, Ubuntu 24.04 arm64 in a virtual machine on the Mac, Swift 6.4.4: `tox -e swift_flightbox` passes with `WA_REQUIRE_ALL_STEPS=1`, 12 steps run, 0 skipped, the host tools needing no change. The first run failed before the Swift steps, on a defect of the Rust library (a key left in released memory), now fixed: see the notes of the macOS run in the design.md of `add-java-swift-flightbox-bindings`. Not run on x86_64._
- [x] 4.3 Check that the job `swift-flightbox` of `ci.yml` needs no change. Verified by actionlint finding nothing in the workflow (the job is not run, CI jobs being written and linted but not run for now).
  - _The YAML needs no change, the job running `tox -e swift_flightbox`; not run, GitHub Actions being disabled._
  - _2026-12-22: task reworded and closed, by the project's policy since 2026-12-22, CI jobs are written and linted but not run for now. actionlint 1.7.12 finds nothing in `.github/workflows/ci.yml` on dev; `tox -e swift_flightbox` itself passed on macOS and on Linux (task 4.2)._

## 5. Documentation

- [x] 5.1 Document the tool in `ports/bindings/swift/README.md`: building, an example run, its place as a development tool. Verified by running the commands as written.
- [x] 5.2 Update `ports/bindings/README.md` and the `CHANGELOG`. Verified by review against the final behaviour.
- [x] 5.3 Run `openspec validate add-swift-flightbox-cli --strict`. Verified by it passing.
  - _Not run: `openspec` is not installed on this Mac. The structure of the deltas was checked by a script (requirements with SHALL and scenarios with WHEN and THEN)._
  - _2026-12-22, openspec 2.3.0 on Windows: the strict run failed on two requirements longer than 500 characters. "Swift file encryption tool" is split, its command-line parity with the Rust tool becoming "Swift tool command line like the Rust tool", and "Swift tool output files" loses its naming rule to "Swift tool output file names"; no wording changed. The strict run then passes._
- [x] 5.4 Record in `unify-flightbox-encryptor-apis` that its Swift renames (8.1) include the host tool. Verified by the note being there, or by the tool using the new names if that change was applied first.
