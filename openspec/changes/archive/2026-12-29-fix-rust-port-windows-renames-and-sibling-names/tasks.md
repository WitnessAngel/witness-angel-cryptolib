## 1. Sibling names taken by directories (RS-PAR-2)

- [x] 1.1 Add the unit tests of design D3 for RS-PAR-2 to `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs`, run on every system:
  - an empty directory at `<path>.tmp-000` makes `open_temporary_output_file()` return `<path>.tmp-001`;
  - an empty directory at `<path>.old-000` makes `move_file_aside()` return `<path>.old-001`;
  - both directories are unchanged and empty afterwards.

  Verified by `cargo test -p wa_flightbox_host_tools --features test-driver` failing on Windows today and passing in WSL.
- [x] 1.2 Add the interop case of design D3 to `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`: empty directories at the first `.tmp-NNN` names of both outputs and at the first `.old-NNN` name of the payload file, `--format cbor --force`, every build. If `fix-c-port-windows-sibling-names-and-suffix-spec` has added the case already, remove its Windows skip for the Rust builds instead. Keep the Go build skipped on Windows, with a reason naming `___REVIEW_PARITY_RUST.md` RS-PAR-2. Verified by the case failing for the native Rust build on Windows before task 1.3, and passing for the `wasm32-wasip1` build.

  Deviation: `fix-c-port-windows-sibling-names-and-suffix-spec` has not landed, so this change adds the case (`test_forced_run_skips_directories_at_sibling_names`). The native C builds fail it on Windows too (the MSYS2 Mbed TLS build gives `Error: cannot create out.crypt.cbor.payload (temporary file)`), so they are skipped on Windows as well, with a reason naming `___REVIEW_PARITY_C.md` C-PAR-1 and the C change, which removes that skip when it lands.
- [x] 1.3 Design D2: in `open_new_sibling_file()` (`lib.rs`), on Windows, when the creation fails with `ErrorKind::PermissionDenied` and `std::fs::symlink_metadata()` of the name succeeds, go on to the next number; else stop as today. Update the doc comments of `open_new_sibling_file()` and `create_new_output_file()` to name the directory case. Verified by tasks 1.1 and 1.2 passing on Windows and in WSL, and by the existing "No free temporary name" and unwritable directory tests still passing.

## 2. Replacing renames on Windows (RS-PAR-1)

- [x] 2.1 Add the unit tests of design D3 for RS-PAR-1 to `lib.rs`, under `#[cfg(windows)]`. A test thread holds the destination open with `OpenOptionsExt::share_mode` without `FILE_SHARE_DELETE`:
  - held for the whole call, `replace_file()` fails with `PermissionDenied` after at least 2 s, and both files are unchanged;
  - released after 300 ms, `replace_file()` succeeds, and the destination holds the source's bytes.

  Verified by the second test failing today.

  Done as `replacing_a_file_held_for_the_whole_call_fails_after_retrying` (the destination held by the test thread itself) and `replacing_a_file_held_for_a_short_time_succeeds` (held by a second thread). Both fail today: the second with `PermissionDenied` (os error 5), the first because that error comes at once, not after 2 s.
- [x] 2.2 Add the stress test of design D3 to `test_c_flightbox_cli_files.py`, on Windows only: 100 rounds per enabled format of "write outputs, read them, replace them with `--force`", every native build, asserting exit 0 and no leftover `.tmp-NNN` or `.old-NNN` file. Verified by it failing for the native Rust build before task 2.3 (record the failure count), and passing for the C and Go builds.

  Done as `test_forced_runs_replace_fresh_outputs_on_windows`; the suite has no slow marker, so it is limited to the native builds. It counts the failed forced runs before asserting. Before task 2.3, on Windows 11, the native Rust build failed 7/100 (json) and 7/100 (cbor) forced runs in a first run, then 4/100 and 2/100, always `Error: cannot replace out.crypt.<format>`; the MSYS2 C Mbed TLS build and the Go build failed 0/200.
- [x] 2.3 Design D1: in `replace_file()` (`lib.rs`), on Windows only, retry `std::fs::rename` after `ErrorKind::PermissionDenied` every 10 ms until 3 s have passed since the first attempt, then return the last error. Rewrite its doc comment: no write-through, the bounded retry, and why. Verified by tasks 2.1 and 2.2 passing on Windows, by `test_forced_run_keeps_previous_outputs_locked_on_windows` and the read-only tests still passing, and by the unit tests of the commit and rollback (fault injection in `wa_flightbox_encrypt_file_cli.rs`) still passing.

  Measured after the fix on Windows 11: the stress test passed five runs in a row, 0 failed forced runs out of 1000 for the native Rust build (14/200 and 6/200 before).

## 3. Documentation (RS-PAR-1 to RS-PAR-5)

- [x] 3.1 `docs/flightbox_specifications/flightbox_cli_specification.md`:
  - §7, "Renames on Windows": add that Rust retries a replacing rename refused with access denied for up to 3 s.
  - §7, "Error locations": add that Rust and Go print the whole location, without truncation.
  - §5, WASI notes: add that the `wasm32-wasip1` tool on Windows does not refuse a colon in the output basename. `-o ab:c` encrypts the input, then fails at the commit with `Error: cannot rename ...` or `Error: cannot replace ...` and exit 1, and can leave an empty file `ab`.
  - §7, "Colons in output basenames": add a sentence for the `wasm32-wasip1` Rust build that points to §5.

  Verified by review against the report's measurements.

  Deviation: the §7 row "Colons in output basenames" was removed by `fix-java-host-tools-windows-names-and-chunk-size` (commit e574786), Java having caught up with C. The row is added back, "Colons in output basenames (section 3.3, step 3, Windows)", holding only the `wasm32-wasip1` sentence that points to §5.
- [x] 3.2 `ports/reimplementations/rust/README.md`, "Differences from the C library": add one bullet for the host tools, pointing to CLI specification §7. It covers renames without write-through and with a bounded retry on Windows, link then unlink, the same-file check through `same_file` on Windows (lexical under WASI), whole error locations, and no colon check under WASI. Verified by review.
- [x] 3.3 CHANGELOG, Development section. On Windows, the Rust host tools:
  - skip a `.tmp-NNN` or `.old-NNN` name taken by a directory (CLI specification §3.6, step 1);
  - retry a replacing rename refused for a short time, instead of failing a `--force` run.

  Verified by review.
- [x] 3.4 Mark RS-PAR-1 to RS-PAR-5 as fixed (RS-PAR-3 for its documentation part) in `___REVIEW_PARITY_RUST.md` (untracked, not committed), with the commits. Verified by review.

## 4. Verification

- [x] 4.1 Run `cargo test` and `cargo clippy --all-targets -- -D warnings` for `wa_flightbox_host_tools` (with `--features test-driver`) on Windows. Run `build_and_test_all_backends.sh` (tox `rust_flightbox`) in WSL. Verified by no failure.

  Done on Windows 11 with Rust 1.96.1 MSVC: `cargo test` and `cargo clippy` pass, and `cargo doc` with `-D warnings` too. In WSL Ubuntu-24.04, tox `rust_flightbox` first failed at `cargo fmt --all --check` on the new unit test of task 1.1 (fixed by commit 4fd5af8), then passed: "All builds and tests passed", interop 2634 passed, 116 skipped, the new directory case running for every Rust build.
- [x] 4.2 Run the interop suite on Windows with `WA_FLIGHTBOX_C_BUILD_DIR` set to the native Rust build, then together with the `wasm32-wasip1` launchers (tox `typescript_flightbox` or the launchers' directory). Verified by no failure, and by the forced subset passing ten times in a row (`-k forced -p no:randomly`). Before this change: 583 passed, 223 skipped, 1 intermittent failure.

  Done with the launchers' directory and Node.js 26.13.1. Native Rust build: 710 passed, 243 skipped, no failure; the forced subset passed ten times in a row (22 passed, 13 skipped each). Native and `wasm32-wasip1` builds together: 1578 passed, 78 skipped, 4 failed. The 4 failures are `test_runs_skip_dangling_links_at_sibling_names` for the WASI build, all four cases, and come before this change (a WASI build of commit b5aab04 fails them the same way): under `node:wasi` on Windows, the exclusive creation follows a symbolic link to nothing. A probe created the link's target, and with the suite's absolute target the creation fails with `Error: cannot create ... (temporary file)`. This is outside this change, and is recorded in `___REVIEW_PARITY_RUST.md`, section (e), for arbitration.
- [x] 4.3 Run `openspec validate fix-rust-port-windows-renames-and-sibling-names --strict`. Verified by it passing.
