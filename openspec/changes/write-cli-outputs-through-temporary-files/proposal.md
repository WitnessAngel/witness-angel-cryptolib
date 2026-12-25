## Why

Two findings of the code review, decided by the maintainer on 2026-12-25, concern how the C, Rust and Go `wa_flightbox_encrypt_file_cli` tools write their outputs:

- **C-12 part 1.** For the cryptainer formats (`json`, `cbor`), without `--force`, the payload file and the cryptainer file are created and written at their final paths. A run interrupted by Ctrl-C, SIGTERM, a kill or a power loss leaves a partial payload file, or a partial cryptainer file, under the name of a finished output. Readers then find a damaged recording where they expect a finished one, and the next run without `--force` refuses it as an existing output. With `--force`, the outputs are written to `<final path>.tmp-NNN` files and renamed at the end, so an interrupt only leaves `.tmp-NNN` files. Section 3.4 of the CLI specification ("MUST NOT leave a file it created behind when it fails") says nothing about interrupts. The maintainer chose option A: always write through temporary files, never a signal handler.
- **C3-2.** Once the outputs are in place, the tools flush their directory on POSIX systems (CLI specification, section 3.6, step 7). When that directory cannot be opened for lack of read permission (`EACCES`, `EPERM`), as for a `0300` drop-box directory, the tools print `Error: cannot synchronize the directory of <file>` and exit 1, while both outputs are complete. This holds for every format, `--format flightbox` included. The maintainer chose to treat such a directory like a file system that cannot flush directories (`EINVAL`): nothing to synchronize, exit 0.

## What Changes

- For the cryptainer formats, the payload file and the cryptainer file are always written to `<final path>.tmp-NNN` files, with or without `--force`. This uses the naming of section 3.6, step 1: the first free number from `000` to `999`, in the directory of the output.
- Without `--force`, the final renames never replace a file. The tools use the same calls as for flightbox files today: `renameat2()` with `RENAME_NOREPLACE` on Linux, `renamex_np()` with `RENAME_EXCL` on Apple systems, `MoveFileExW()` without `MOVEFILE_REPLACE_EXISTING` on Windows, or `link()` then `unlink()`, and a check then a rename where none of them works. With `--force`, the renames replace the previous outputs, as today.
- An output that appears during a run without `--force` is reported at the final rename with `Error: <path> already exists (use --force to overwrite it)`, as for flightbox files, and left as it is. A symbolic link to nothing at an output path is reported the same way. Today both give `Error: cannot create <path> (existing file?)` at creation.
- A temporary file that cannot be created gives `Error: cannot create <path> (temporary file)` and the hint about leftover `.tmp-NNN` files, with or without `--force`.
- If the cryptainer file cannot be renamed after the payload file was, a run without `--force` deletes the new payload file. This is the rollback of section 3.6, step 5, when no previous payload file was moved aside.
- `--format flightbox` keeps its temporary file `<flightbox file>~`. That file already gives this guarantee: it is renamed at the end, without replacing a file unless `--force` is given. It is also the name that wacryptolib reads as an unfinished recording (`docs/specifications/flightbox_file_format.md`).
- The CLI specification states that an interrupted run never leaves a partially written file at the path of the cryptainer file, the payload file or the flightbox file. It also states which files such a run may leave: `.tmp-NNN` files, `<flightbox file>~`, and with `--force` a `<payload file>.old-NNN` file. It says how to recognize them.
- The directory flush takes a directory that cannot be opened because of its permissions (`EACCES`, `EPERM`) as having nothing to synchronize, for every format. Other failures still give `Error: cannot synchronize the directory of <file>` and exit 1.
- The interop suite runs new tests on the C, Go and Rust builds: an interrupted run, an output appearing during the run, and a write-only output directory.

No library API, option or wire format changes. The tools install no signal handler.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `c-flightbox-encryptor`: new requirements for outputs written through temporary files, interrupted runs, and a directory that cannot be opened for its synchronization.
- `rust-flightbox-encryptor`: the same three requirements for the Rust host tools.
- `go-flightbox-encryptor`: the requirements on temporary files and interrupted runs. "Output durability and file names" changes for a directory that cannot be opened.

`cli-overwrite-protection` is not touched: it covers the Python `flightbox` CLI, not these host tools.

## Impact

- C: `ports/reimplementations/c-language/tools/wa_tool_common.c` (`wa_tool_open_temporary_output_file`, `wa_tool_sync_directory_of_file`), `wa_tool_common.h`, and `tools/wa_flightbox_encrypt_file_cli.c` (`wa_cli_output_open`, `wa_cli_output_move_to_final_path`, `wa_cli_commit_outputs`).
- Rust: `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs` (`open_temporary_output_file`, `sync_directory_of_file`, and a new `rename_without_replacing` taken from `FlightboxFileOutput::rename`). Also `src/bin/wa_flightbox_encrypt_file_cli.rs` (`CliOutput`, `commit_outputs`, `FlightboxFileOutput::rename`) and the tests of the crate.
- Go: `ports/reimplementations/go/internal/hosttools/` (`OpenTemporaryOutputFile`, `syncDirectoryOfFile` in `output_files_posix.go`) and `cmd/wa_flightbox_encrypt_file_cli/main.go` (`cliOutput`, `commitOutputs`), with their tests. `flightbox.EncryptToFiles` shares `hosttools.SyncDirectoryOfFile`, so it also accepts a directory that cannot be opened.
- Interop suite: `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`, `test_flightbox_file_interop.py`, and a helper that starts a tool without waiting for it, in `c_flightbox_interop_support.py`.
- `docs/flightbox_specifications/flightbox_cli_specification.md`: sections 3.4 to 3.6, 3.8, 6, 7 and 8. Also the READMEs of the C and Go ports, and `CHANGELOG`.
- To be implemented after `align-rust-cli-cryptainer-file-handling`, whose Rust helpers this change uses (design D7).

Out of scope:
- the Java and Swift tools, which keep writing the cryptainer formats at their final paths without `--force`, and which section 7 lists;
- the test drivers, whose `--output-cryptainer`, `--output-payload` and `--output-flightbox` files are written at their final paths;
- library helpers that write files, such as Go's `flightbox.EncryptToFiles` for the cryptainer layouts and the CPython writers of `refuse-cryptainer-overwrite`;
- reclaiming leftover `.tmp-NNN` and `.old-NNN` files (C-12 part 2, closed by `daef373`).
