## 1. Shared file helpers

- [ ] 1.1 Add `DEFAULT_OUTPUT_PERMISSIONS`, `permissions_of_replaced_file` and `create_new_output_file` to `wa_flightbox_host_tools/src/lib.rs` (design D1). Their doc comments state the rules of section 3.6, step 2: `lstat`, regular files only, exact bits set before any write, deletion of the file if setting them fails. Verified by new Unix unit tests:
  - a `0600` regular file gives `Some(0o600)`;
  - a symbolic link to a `0666` file, a directory and a missing path give `None`;
  - `create_new_output_file(_, Some(0o664))` creates a `0664` file and refuses an existing path.
- [ ] 1.2 Add `file_is_read_only` to `lib.rs`, with `MetadataExt::file_attributes()` of `symlink_metadata` on Windows and `false` elsewhere (design D3). Verified by a `#[cfg(windows)]` unit test: true for a read-only file, false for a writable file, a read-only directory and a missing path.
- [ ] 1.3 Rebuild `FlightboxFileOutput::create` and `FlightboxFileOutput::rename` in `wa_flightbox_encrypt_file_cli.rs` on these helpers, removing their own `#[cfg(unix)]` permission code and `is_file() && readonly()` test. Verified by `tests/encrypt_file_cli_flightbox_files.rs` passing unchanged on Windows and in WSL, `replaced_flightbox_file_keeps_its_permissions` and the read-only case of `failed_forced_runs_keep_the_existing_flightbox_file_and_leave_no_temporary_file` included.

## 2. Permissions of the cryptainer outputs (POSIX)

- [ ] 2.1 Have `open_new_sibling_file` take the permissions to give. `open_temporary_output_file(final_path)` passes `permissions_of_replaced_file(final_path)`, and `move_file_aside` passes `None` (design D1). Verified by a Unix unit test: the temporary file of a `0600` final path is `0600` as soon as it is created, and that of a final path that is a link to a `0666` file has the default bits.
- [ ] 2.2 Give `open_output_file` the `0o644` creation mode, for the CLI outputs without `--force` and for the test driver's outputs (design D1). Verified by `output_files_are_created_exclusively_unless_forced` still passing, and by the integration test of 2.3.
- [ ] 2.3 Add Unix integration tests to `tests/encrypt_file_cli_output_files.rs`, in each enabled format (design D4):
  - outputs replaced with `--force` keep `0600` and `0664`;
  - a payload file that replaces nothing gets the default bits;
  - symbolic links at both output paths are replaced by regular files with the default bits, their targets being unchanged;
  - under `sh -c 'umask 000; exec "$0" "$@"'`, new outputs are `0644`.

  Verified by `cargo test -p wa_flightbox_host_tools` passing in WSL, with the tests failing on the code before 2.1 and 2.2.
- [ ] 2.4 Update the doc comments of `CliOutput`, `open_output_file` and `open_temporary_output_file`, and the module comment of the CLI, to say that replaced outputs keep their permission bits. Update the "Permissions kept on replacement, `0644` default" row of section 7 of the CLI specification: Java and Swift only, with Go and native Rust behaving like C. Verified by review against the code.

## 3. Read-only outputs (Windows)

- [ ] 3.1 In `commit_outputs`, under `arguments.is_forced` and before `move_file_aside`, check `cryptainer_output.final_path` and then `payload_path` with `file_is_read_only`. The first hit prints `Error: cannot replace <path> (read-only file)` and returns `false` (design D3). Verified by 3.2 and 3.3.
- [ ] 3.2 Add a `#[cfg(windows)]` unit test to the CLI binary's `tests` module, for a commit with a read-only previous payload file. It checks that `commit_outputs` returns `false`, that no `out.crypt.json.payload.old-000` was created, and that only the previous files are left after `discard`. Verified by it passing on Windows.
- [ ] 3.3 In `tests/encrypt_file_cli_output_files.rs`:
  - make `forced_run_over_a_read_only_cryptainer_keeps_the_existing_pair` expect `Error: cannot replace <cryptainer> (read-only file)`;
  - add a Windows test for a read-only payload file, with `--force` and with `--force --bundle`: exit 1, that message, both previous outputs unchanged, no `.tmp-NNN` or `.old-NNN` left, then a successful run once the attribute is cleared.

  Verified by `cargo test -p wa_flightbox_host_tools` on Windows, with the new test failing on the code before 3.1.
- [ ] 3.4 Update the "Read-only check before the commit (Windows)" row of section 7 of the CLI specification: Java only, plus the `wasm32-wasip1` build of Rust. Add "nor read-only attribute" to the WASI list of section 5 (design D5 and D6). Verified by review against the code and the test results.

## 4. Interoperability suite

- [ ] 4.1 In `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`, update `test_forced_run_keeps_previous_outputs_locked_on_windows`:
  - skip its (payload, read-only) case only for Java and non-native builds;
  - replace the out-of-date Rust comment;
  - assert ` (read-only file)` for a read-only lock in the C, Go and native Rust builds.

  Verified by the test passing on Windows with a C build and the Rust debug build, its read-only payload case running for Rust.
- [ ] 4.2 Make `test_forced_run_keeps_permissions_of_replaced_outputs` and `test_forced_run_replaces_symlinked_outputs_by_regular_files` run for C, Go and native Rust builds, skipping the others with their reasons (design D5). Verified in WSL with the Rust debug build and the Go host tools: both tests run, not skipped, and pass for each document format. If Go fails, keep it skipped and record why in this task.
- [ ] 4.3 Add a POSIX test that runs the CLI under `os.umask(0)`, restored afterwards, for the same builds. It checks that outputs replacing nothing are `0644`, with and without `--force`. Verified by it passing in WSL for C, Go and Rust, and failing for Rust on the code before 2.2.

## 5. Decision record

- [ ] 5.1 Update item 1 of section 8 of the CLI specification: Rust no longer deviates on the read-only check and the permissions. Rust stays listed for the write-through renames and the Windows same-file check, and Java and Swift stay listed for all their points. Set the "As of" date of section 7. Verified by review: no row or item names Rust for these two points, and the date is set.
- [ ] 5.2 Check the "Differences from the C library" section of `ports/reimplementations/rust/README.md`. It lists neither point today, so it stays unchanged, unless a sentence elsewhere in the README describes the old behaviour. Verified by a search of the README for "permission" and "read-only".
- [ ] 5.3 Add a line under "Development" in `CHANGELOG`: the Rust `wa_flightbox_encrypt_file_cli` keeps the permission bits of the outputs it replaces, creates new outputs with `0644`, and refuses read-only outputs on Windows before moving anything, as the C and Go tools do, for every format. Verified by review against the final behaviour.

## 6. Integration runs

- [ ] 6.1 Run `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` in `ports/reimplementations/rust` on Windows (MSVC), and `cargo test --no-default-features --features wa-cbor,backend-rustcrypto` too. Verified by no warning and no failure. Record the counts here.
- [ ] 6.2 Run the same in WSL `Ubuntu-24.04`, by piping a script to `wsl.exe -d Ubuntu-24.04 bash -l` through stdin, with `CARGO_TARGET_DIR` in the WSL home. Verified by no warning and no failure. Record the counts here.
- [ ] 6.3 Run `test_c_flightbox_cli_files.py` and `test_flightbox_file_interop.py` on Windows, with `WA_FLIGHTBOX_C_BUILD_DIR` listing a C build (from `wacl-toolchains/c_builds/`) and the Rust debug build built with `--features wa_flightbox_host_tools/test-driver`, separated by `;`. Verified by no failure, the read-only cases running for Rust. Record the counts and the skips here.
- [ ] 6.4 Run the whole interop suite in WSL with the Rust debug build, the Go host tools and a C build when one is available, separated by `:`. Verified by no failure, the permission tests running for Rust and Go. Record the counts and the skips here.
- [ ] 6.5 Run `openspec validate align-rust-cli-cryptainer-file-handling --strict`. Verified by it passing.

## Workflow follow-up

- Archive the change once the tasks are done and reviewed. This merges the two requirements into `openspec/specs/rust-flightbox-encryptor/spec.md`.
