## 1. CLI specification

- [ ] 1.1 In section 3.4 of `docs/flightbox_specifications/flightbox_cli_specification.md`:
  - steps 8 and 12 create the temporary file of the output (section 3.6, step 1), with or without `--force`;
  - add a paragraph "Interrupted runs" after the list of steps. A tool installs no signal handler. An interrupted run (Ctrl-C, SIGTERM, a kill, a power loss) is not a failure in the sense of the first sentence, and never leaves a partially written file at the path of the cryptainer file, the payload file or the flightbox file. It can leave `<final path>.tmp-NNN` files (`NNN` being three digits, next to the output), with `--force` a `<payload file>.old-NNN` file, or `<flightbox file>~`. Say what each one is and what to do with it, and describe the commit window of design D8.

  Verified by review against design D8.
- [ ] 1.2 In section 3.5, replace the sentence on outputs created exclusively without `--force`. An output that appears during the run now makes the final rename fail with `Error: <path> already exists (use --force to overwrite it)`. A link to nothing is reported at that rename, with that line. Verified by review against design D3.
- [ ] 1.3 In section 3.6:
  - give it a title that covers both modes (for example "Temporary files and replacement (`--force`)");
  - make step 1 apply with and without `--force`, the hint included;
  - move the list of calls that rename without replacing a file (now under "Flightbox files") into step 4, for the cryptainer formats without `--force`. The flightbox bullet then points to it;
  - replace "Without `--force`, the outputs are written at their final paths directly" by the rules of design D4: steps 1, 4, 5 and 7 apply, without moving anything aside, and steps 2 and 3 do not;
  - in step 7, add that a directory that cannot be opened for lack of permission (`EACCES`, `EPERM`, for example a `0300` drop-box directory) has nothing to flush, like `EINVAL`. Other failures keep exit 1.

  Verified by review: no sentence says that an output is written at its final path.
- [ ] 1.4 In section 3.8, say that `Error: cannot rename <temporary file> to <path>` also occurs for the cryptainer formats without `--force`. In section 6, add to the list of CLI tests: interrupted runs, an output appearing during a run, and a write-only output directory. Verified by review.
- [ ] 1.5 In section 7, set the "As of" date and add two rows:
  - "Outputs without `--force` (section 3.6)": Java and Swift write the cryptainer formats at their final paths, so an interrupted run can leave a partial file there, and an output that appears during the run gives `Error: cannot create <path> (existing file?)`;
  - "Directory that cannot be opened (section 3.6, step 7)": Java and Swift fail with `Error: cannot synchronize the directory of <path>` and exit 1, for flightbox files, the only outputs whose directory they flush.

  In section 8, item 1, add both points to the list for Java and Swift. Verified by review against `FlightboxEncryptFileCli.java` (`synchronizeDirectoryOfFile`) and `HostFiles.swift` (`synchronizeDirectory(ofFile:)`).

## 2. Directory that cannot be opened (C3-2)

- [ ] 2.1 C: in `wa_tool_sync_directory_of_file` (`ports/reimplementations/c-language/tools/wa_tool_common.c`), return 0 when `open()` of the directory fails with `EACCES` or `EPERM` (design D6). Update its comment and that of `wa_tool_common.h`. Verified by the interop tests of 2.4 for the C builds.
- [ ] 2.2 Rust: in `sync_directory_of_file` (`wa_flightbox_host_tools/src/lib.rs`), return `Ok(())` when `File::open(directory_path)` fails with `ErrorKind::PermissionDenied`, and update its doc comment. Add a `#[cfg(unix)]` unit test: a file of a `0300` directory gives `Ok`. The test returns early if that directory can be opened anyway (running as root). Verified by `cargo test -p wa_flightbox_host_tools` in WSL, the test failing on the code before the change.
- [ ] 2.3 Go: in `syncDirectoryOfFile` (`internal/hosttools/output_files_posix.go`), return nil when `os.Open` fails with an error matching `fs.ErrPermission`. Update the doc comments of `SyncDirectoryOfFile` and `flightbox.EncryptToFiles`. Add a test in `internal/hosttools`: a `0300` directory gives nil, skipped when `os.Geteuid() == 0`. Keep `TestDirectoryThatCannotBeSynchronizedFailsTheRun` and `TestFlightboxFormatDirectoryThatCannotBeSynchronizedFailsTheRun`: they inject another failure. Verified by `go test ./...` in WSL, the new test failing on the code before the change.
- [ ] 2.4 Interop: add `test_write_only_output_directory` to `test_c_flightbox_cli_files.py`, for each document format, with and without `--force`, and the same with `--format flightbox` to `test_flightbox_file_interop.py`. Each runs with `-o box/out`, `box` being `0300`, and checks exit 0, the printed paths, and that the outputs decrypt or load once the permissions are restored. They are POSIX only, skipped when `os.geteuid() == 0`. They are skipped for Java and Swift, with section 7 as the reason, and for a `wasm32-wasip1` build only if its runtime cannot work in such a directory, the reason being recorded here. Verified in WSL for C, Go and Rust builds, each test failing on the code before 2.1 to 2.3.

## 3. C tool: outputs always through temporary files

- [ ] 3.1 Give `wa_tool_open_temporary_output_file` an `is_forced` argument. Without it, the file gets `WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS`, and no `lstat` or `fchmod` of the final path is done (design D5). Update the declaration and comment in `wa_tool_common.h`. Verified by building the tools with `-Werror` (`build_and_test_all_backends.sh`).
- [ ] 3.2 In `tools/wa_flightbox_encrypt_file_cli.c`:
  - `wa_cli_output_open` always creates a temporary file, and prints ` (temporary file)` and the hint on failure, with or without `--force`;
  - `wa_cli_output_move_to_final_path` takes `is_forced`, and without it calls `wa_tool_rename_without_replacing`, mapping 1 to `Error: <path> already exists (use --force to overwrite it)` and -1 to `Error: cannot rename <temporary file> to <path>`;
  - `wa_cli_commit_outputs` runs the renames and the rollback in both modes (design D4);
  - update the comments of `wa_cli_output_t`, `wa_cli_commit_outputs` and the file header.

  Verified by the interop tests of 3.4 and 3.5 and the existing ones passing for the C builds.
- [ ] 3.3 Add a `start_cli` method to the build class of `c_flightbox_interop_support.py`. It starts the tool with stdin as a pipe and stdout and stderr in files, and returns the process, to be stopped with `_kill_process_tree` or waited for with the suite's timeout. Verified by the tests of 3.4.
- [ ] 3.4 Add these tests to `test_c_flightbox_cli_files.py` (design D9):
  - `test_interrupted_run_leaves_no_partial_output`, with and without `--force`, in each document format: write one chunk to stdin, wait (60 s at most) for the payload's `.tmp-000`, kill, then check that the final paths are absent or unchanged, and that every new name ends with `.tmp-` and three digits;
  - `test_output_appearing_during_the_run_is_kept`: create `out.crypt.json` while the tool waits for input, close stdin, then check exit 1, the "already exists" line, the file unchanged, and no other new file;
  - `test_dangling_link_at_an_output_path_is_refused_at_the_rename`, POSIX and Windows where links can be created.

  Run `test_forced_run_without_free_temporary_name_tells_leftovers_can_be_deleted` without `--force` too, and rename it. The new tests skip Java and Swift, naming section 7. Until groups 4 and 5 are done, they also skip Rust and Go, with the reason "not implemented yet". Verified with the C builds on Windows and in WSL: the new tests pass, and fail on the code before 3.2.
- [ ] 3.5 Add `test_interrupted_flightbox_file_leaves_only_the_temporary_file` to `test_flightbox_file_interop.py`: with `--format flightbox`, kill once `out.flightbox~` exists, then check that no `out.flightbox` exists and that `out.flightbox~` is the only new file. Verified for the C, Rust and Go builds, which already behave this way.
- [ ] 3.6 Update the C README (`ports/reimplementations/c-language/README.md`, the paragraph on `--force`): outputs are always written to `<output>.tmp-NNN` files and renamed at the end, without replacing a file unless `--force` is given, and an interrupted run leaves only such files. Verified by review against the code.

## 4. Rust tool (after `align-rust-cli-cryptainer-file-handling`)

- [ ] 4.1 Check that `align-rust-cli-cryptainer-file-handling` is implemented (`create_new_output_file`, `permissions_of_replaced_file` and `file_is_read_only` in `lib.rs`, and the read-only check in `commit_outputs`). If it is not, implement it first, or follow the fallback of design D7. Verified by `grep` of these names in `wa_flightbox_host_tools/src/lib.rs`.
- [ ] 4.2 In `wa_flightbox_host_tools/src/lib.rs`:
  - move the rename without replacement out of `FlightboxFileOutput::rename` into a public `rename_without_replacing`, which returns `ErrorKind::AlreadyExists` for an existing destination (design D2);
  - give `open_temporary_output_file` an `is_forced` argument (design D5).

  Add unit tests: an existing file and a dangling link (Unix) give `AlreadyExists` and are unchanged, and a free name is renamed, leaving no source. Verified by `cargo test -p wa_flightbox_host_tools`.
- [ ] 4.3 In `src/bin/wa_flightbox_encrypt_file_cli.rs`:
  - `CliOutput::open` always creates a temporary file, with the same messages as C;
  - `CliOutput::commit` takes `is_forced` and, without it, calls `rename_without_replacing` through a new `rename_without_replacing_of_commit` test seam, with the messages of 3.2;
  - `commit_outputs` drops its early return without `--force`, and runs the rollback in both modes (design D4);
  - `FlightboxFileOutput::rename` calls `rename_without_replacing`;
  - update the module comment and the doc comments of `CliOutput`.

  Verified by 4.4.
- [ ] 4.4 Add unit tests to the CLI binary, next to `a_failed_commit_puts_the_previous_payload_file_back`, for a commit without `--force`:
  - when the cryptainer rename is made to fail, the renamed payload file is deleted and no file is left;
  - when its deletion fails too, nothing is deleted and the files are listed.

  In `tests/encrypt_file_cli_output_files.rs`, check that a run without `--force` leaves no `.tmp-NNN` file and leaves a leftover `.tmp-000` alone. Remove the Rust skip of 3.4. Verified by `cargo test -p wa_flightbox_host_tools` on Windows and in WSL, and by the tests of 3.4 passing for the native Rust build and the `wasm32-wasip1` build when available.

## 5. Go tool

- [ ] 5.1 Give `hosttools.OpenTemporaryOutputFile` an `isForced` argument (design D5), and update its doc comment. Verified by `go vet -tags wa_test_driver ./...`.
- [ ] 5.2 In `cmd/wa_flightbox_encrypt_file_cli/main.go`:
  - `cliOutput.open` always creates a temporary file, with the messages of C;
  - `cliOutput.moveToFinalPath` takes `isForced`, and without it calls `renameWithoutReplacement`, mapping `fs.ErrExist` to the "already exists" line and other errors to `cannot rename`;
  - `commitOutputs` runs the renames and the rollback in both modes (design D4);
  - update the package comment and the comments of `cliOutput` and `commitOutputs`.

  Verified by 5.3.
- [ ] 5.3 In the tests of `cmd/wa_flightbox_encrypt_file_cli`:
  - expect `(temporary file)` and the hint in `TestRejectedMetadataIsReportedBeforeAnyOutputIsCreated`;
  - add a test where the cryptainer rename without replacement is made to fail (injection of `renameWithoutReplacement`), which leaves no file;
  - add a test where an existing cryptainer appears before the rename, which is kept with the "already exists" line.

  Remove the Go skip of 3.4. Verified by `ports/reimplementations/go/build_and_test_go.sh` on Windows and in WSL, and by the tests of 3.4 passing for the Go build.
- [ ] 5.4 Update the Go README (`ports/reimplementations/go/README.md`, the list on output files) like the C README in 3.6. Add a line under "Development" in `CHANGELOG` for the three ports:
  - outputs of the cryptainer formats are always written to `.tmp-NNN` files and renamed at the end, without replacing a file unless `--force` is given, so that an interrupted run never leaves a partial output;
  - the two message changes of design D3;
  - a directory that cannot be opened is no longer a failure of the directory flush, also for Go's `flightbox.EncryptToFiles`.

  Verified by review against the final behaviour.

## 5b. Go review findings GO-2 and GO-3 (added 2026-12-26)

- [ ] 5b.1 Tests first, in the interop suite:
  - `test_forced_run_skips_dangling_links_at_sibling_names` in `test_c_flightbox_cli_files.py`, POSIX only (and Windows when symbolic links can be created): dangling links at `<output>.crypt.cbor.payload.tmp-000`, `<output>.crypt.cbor.tmp-000` and `<output>.crypt.cbor.payload.old-000`, both outputs existing, `--force`; expect exit 0, the `001` names used and the links unchanged; and the same without `--force` for the `.tmp-000` links once groups 3 to 5 are done;
  - `test_forced_flightbox_run_keeps_a_read_only_leftover_temporary_file` in `test_flightbox_file_interop.py`, Windows only: a leftover `out.flightbox~` with the read-only attribute, `-o out --format flightbox --force`; expect exit 1, `Error: cannot replace <path>~ (read-only file)`, the file unchanged and no `out.flightbox`.

  Check that both fail today for C, Rust and Go (the first in WSL, the second on Windows), and record how each fails.
- [ ] 5b.2 GO-3, design D11: in `wa_tool_open_new_sibling_file` (C), `open_new_sibling_file` (Rust, after the align change) and `openNewSiblingFile` (Go), go on only when the creation fails because the name exists (`EEXIST`, `ErrorKind::AlreadyExists`, `fs.ErrExist`), and drop the second check of the name. Update their comments. Add unit tests where the ports have them: Rust in `lib.rs` (`#[cfg(unix)]`, a dangling link at `.tmp-000`), Go in `internal/hosttools` (skipped on Windows when links cannot be created). Verified by 5b.1 in WSL and the unit tests.
- [ ] 5b.3 GO-2, design D10: before deleting a leftover `<flightbox file>~` with `--force`, call the read-only helper of the port, and refuse with `Error: cannot replace <path>~ (read-only file)`: Go `newFlightboxFileOutput` (`main.go`, reporting the error itself rather than through the library's sink failure), Rust `FlightboxFileOutput::create`, C where the tool deletes the leftover. Add a Windows case with a read-only `~` file to `TestFlightboxFormatForcedRunKeepsPermissionsOrRefusesReadOnlyFiles` (Go) and to the Rust CLI tests. Verified by 5b.1 on Windows for C, Rust and Go.
- [ ] 5b.4 CLI specification section 3.6: in step 1, "fails because the name exists, whatever it names (a symbolic link to nothing included)"; under "Flightbox files", with `--force`, a read-only leftover temporary file is refused with `Error: cannot replace <flightbox file>~ (read-only file)` before it is deleted. Add both to the CHANGELOG line of 5.4. Verified by review.
- [ ] 5b.5 Mark GO-2 and GO-3 as fixed in `___CODE_REVIEW_GO_PORT.md` (untracked, not committed), with the commits.

## 6. Integration runs

- [ ] 6.1 Run `ports/reimplementations/c-language/build_and_test_all_backends.sh` in WSL `Ubuntu-24.04`, and the C builds of `wacl-toolchains/c_builds/` on Windows. Verified by no failure. Record the builds used here.
- [ ] 6.2 Run `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` in `ports/reimplementations/rust`, plus `cargo test --no-default-features --features wa-cbor,backend-rustcrypto`. Run them on Windows (MSVC) and in WSL, by piping a script to `wsl.exe -d Ubuntu-24.04 bash -l` through stdin, with `CARGO_TARGET_DIR` in the WSL home. Verified by no warning and no failure. Record the counts here.
- [ ] 6.3 Run `ports/reimplementations/go/build_and_test_go.sh` on Windows and in WSL. Verified by no failure.
- [ ] 6.4 Run `pytest ports/reimplementations/c-language/tests/interop` on Windows and in WSL. Set `WA_FLIGHTBOX_C_BUILD_DIR` to a C build, the Rust debug build with `--features wa_flightbox_host_tools/test-driver`, the Go tools (`go build -tags wa_test_driver -o DIR/ ./cmd/...`) and, when available, the `wasm32-wasip1` tools with their Node.js launchers. Verified by no failure, and by the new tests running, not skipped, for C, Rust and Go. Record the counts and the skips here.
- [ ] 6.5 Run `openspec validate write-cli-outputs-through-temporary-files --strict`. Verified by it passing.

## Workflow follow-up

- Archive the change once the tasks are done and reviewed. This merges the requirements into `openspec/specs/c-flightbox-encryptor/spec.md`, `rust-flightbox-encryptor/spec.md` and `go-flightbox-encryptor/spec.md`.
- Update the C3-2 and C-12 part 1 entries of the review file with the commits.
