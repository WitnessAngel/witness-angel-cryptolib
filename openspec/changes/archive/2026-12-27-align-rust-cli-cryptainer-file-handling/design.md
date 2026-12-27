## Context

The Rust file encryption tool (`ports/reimplementations/rust/wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs`) has two output paths. See proposal.md (Why) for the gap between them.

- **Cryptainer formats.** `CliOutput::open` creates an output in one of two ways. Without `--force`, it calls `open_output_file(final_path, false)`. With `--force`, it calls `open_temporary_output_file(final_path)`, which goes through `open_new_sibling_file(final_path, "tmp")` and back to `open_output_file(sibling_path, false)`, all in `wa_flightbox_host_tools/src/lib.rs`. `open_output_file` sets no mode, so std creates files with `0666` narrowed by the umask. `commit_outputs` then runs, with `--force`:
  1. it calls `move_file_aside(payload_path)` when a file exists there;
  2. `CliOutput::commit` renames the payload file, then the cryptainer, through `replace_file_of_commit`;
  3. on failure, it rolls back.

  No permission bits are read, and nothing is checked for read-only files.
- **`--format flightbox`.** `FlightboxFileOutput::create` reads the replaced file's bits with `std::fs::symlink_metadata`, keeping them only when `is_file()` and masking them with `0o777`. It creates the temporary file with `OpenOptionsExt::mode` (`0o644` by default), then sets the exact bits with `File::set_permissions` before the first write. Under `#[cfg(windows)]`, `FlightboxFileOutput::rename` refuses a read-only flightbox file (`is_file() && permissions().readonly()`) before it renames.

The C reference is `ports/reimplementations/c-language/tools/wa_tool_common.c`:
- `WA_TOOL_DEFAULT_OUTPUT_PERMISSIONS` is `0644`, for every output, test driver outputs included;
- `wa_tool_get_permissions_of_replaced_file` calls `lstat`, keeping the bits of regular files only (since `515be23`, a link's target gives none);
- `wa_tool_apply_permissions_of_replaced_file` calls `fchmod`, and deletes the file if that fails;
- `wa_tool_file_is_read_only` calls `GetFileAttributesW`, which does not follow reparse points, and excludes directories.

`wa_cli_commit_outputs` checks the cryptainer file, then the payload file, for the read-only attribute before `wa_tool_move_file_aside`. The Go tool (`internal/hosttools/`, `cmd/wa_flightbox_encrypt_file_cli/main.go`) does the same.

## Goals / Non-Goals

**Goals:**
- One copy of the permission and read-only rules in `wa_flightbox_host_tools`, used by both output paths.
- The behaviour of C's `wa_tool_common.c` on each point: default mode, exact bits, links not followed, the read-only check and its order.
- The interop tests check native Rust builds on these points, not only C.

**Non-Goals:**
- Moving the read-only check before the encryption (section 3.4 allows it, but open point 1 of section 8 leaves it to all ports at once).
- The `wasm32-wasip1` build (D5).
- Changing `move_file_aside`, the rollback, or the messages of other failures.

## Decisions

### D1. Shared helpers in `lib.rs`

`wa_flightbox_host_tools/src/lib.rs` gains three items, and the existing creation functions are built on them:
- `DEFAULT_OUTPUT_PERMISSIONS: u32 = 0o644`.
- `permissions_of_replaced_file(path) -> Option<u32>`: the bits (`& 0o777`) of a regular file at `path`, from `symlink_metadata`. It returns `None` for a missing path, a link or a directory, and always off Unix.
- `create_new_output_file(path, replaced_permissions: Option<u32>) -> io::Result<File>`: exclusive creation (`create_new`), with `OpenOptionsExt::mode(replaced_permissions.unwrap_or(0o644))` on Unix. When `Some`, `File::set_permissions` then sets exactly those bits. If that fails, the file is deleted and the error is returned, as in `wa_tool_apply_permissions_of_replaced_file`.

How the existing functions change:
- `open_output_file(path, force)` keeps its signature and gets the `0o644` creation mode. So the test driver's outputs (`wa_flightbox_test_driver.rs`, `open_output_file(path, true)`) get it too, like C's `wa_tool_open_output_file`.
- `open_new_sibling_file` takes the permissions to give. `open_temporary_output_file(final_path)` passes `permissions_of_replaced_file(final_path)`. `move_file_aside` passes `None`: its empty reserving file is replaced by the renamed payload file, which keeps its own bits.
- `FlightboxFileOutput::create` drops its own `#[cfg(unix)]` code and calls `create_new_output_file(temporary_path, is_forced.then(|| permissions_of_replaced_file(final_path)).flatten())`.

The bits are read when the temporary file is created, not at the commit. This follows C: the file is never readable by others in the meantime, even if it is copied before the rename.

Alternative: a `mode` argument on `open_output_file`. Rejected, because every caller would then repeat the `lstat` rule.

### D2. Bits set from creation, not after the rename

The temporary file gets the replaced file's bits before a single byte is written to it, as `FlightboxFileOutput::create` already does. Setting them after the commit (`set_permissions` on the final path) would leave a window where the new payload ciphertext is readable by others, and it would follow a link at the final path.

### D3. Windows read-only check in `commit_outputs`, before anything moves

`file_is_read_only(path) -> bool` is added to `lib.rs`. Under `#[cfg(windows)]`, it takes `symlink_metadata(path)` and tests `MetadataExt::file_attributes()` for `FILE_ATTRIBUTE_READONLY` (`0x1`) set and `FILE_ATTRIBUTE_DIRECTORY` (`0x10`) clear, which mirrors `wa_tool_file_is_read_only`. It returns `false` elsewhere. On POSIX systems, replacing a file only depends on its directory.

`commit_outputs` calls it first under `arguments.is_forced`, on `cryptainer_output.final_path`, then on `payload_path`. The latter is checked even with `--bundle`, where it is the leftover payload file that would be moved aside and deleted. The first hit prints `Error: cannot replace <path> (read-only file)` and returns `false` before `move_file_aside`. `main` then discards both temporary files through `CliOutput::discard`, as for any other failure.

`FlightboxFileOutput::rename` calls the same helper in place of its own `is_file() && readonly()` test. The only difference: a read-only symbolic link at the flightbox path is now refused with the read-only message, as in C, where the rename used to fail with `Error: cannot replace <path>`.

Alternative: check before the encryption, in `check_outputs`. Rejected for now (see Non-Goals). The check stays where C has it, and a later decision can move it in every port.

### D4. Tests

- **Unit tests in `lib.rs`.** On Unix:
  - a temporary file replacing a `0600` file is `0600`, and so is the file of `move_file_aside`'s payload once renamed;
  - over a link to a `0666` file, `permissions_of_replaced_file` is `None`, and the file gets the default bits;
  - `create_new_output_file(_, Some(0o664))` gives exactly `0664`. The umask cannot be set without `unsafe` or `libc`, so this case relies on `set_permissions`, which overrides it.

  On Windows: `file_is_read_only` is true for a read-only file, false for a writable file, a read-only directory and a missing path.
- **Unit test in the CLI binary** (`#[cfg(windows)]`, next to `a_failed_commit_puts_the_previous_payload_file_back`). It runs `commit_outputs` with a read-only previous payload file, and checks that the call fails and that no `.old-NNN` file was created. After `discard`, only the previous files are left.
- **Integration tests** (`tests/encrypt_file_cli_output_files.rs`):
  - on Windows, a read-only payload file is refused, with and without `--bundle`;
  - `forced_run_over_a_read_only_cryptainer_keeps_the_existing_pair` now expects ` (read-only file)`;
  - on Unix, replaced outputs keep `0600` and `0664`, and links are replaced by regular files;
  - outputs that replace nothing are `0644` when the tool runs under `sh -c 'umask 000; exec "$0" "$@"'`. The umask is set in a child shell, so the crate needs no unsafe code.
- **Interop suite** (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`):
  - `test_forced_run_keeps_previous_outputs_locked_on_windows` skips its (payload, read-only) case only for Java and for non-native builds, and its out-of-date comment about Rust goes. For a read-only lock, it asserts ` (read-only file)` for the implementations that follow C on that row.
  - `test_forced_run_keeps_permissions_of_replaced_outputs` and `test_forced_run_replaces_symlinked_outputs_by_regular_files` run for C, Go and native Rust. Go already behaves like C, but the first of these tests skipped it.
  - A new test runs the tool under `os.umask(0)` and checks the `0644` default for the same implementations. Under the usual umask `022`, `0666` and `0644` cannot be told apart.

### D5. WASI build unchanged

`#[cfg(unix)]` and `#[cfg(windows)]` are both false for `wasm32-wasip1`. WASI preview 1 has no permission bits, and Rust's WASI `Metadata` reports no read-only attribute. So that build keeps its current behaviour, and the interop tests above skip non-native builds with that reason. The tests are skipped inside their bodies (`c_build.target_architecture != "native"`), not through `WASI_UNSUPPORTED_TESTS`, because only some parameter cases are concerned. Section 5 of the CLI specification gains "nor read-only attribute" in its WASI list.

### D6. Documentation

Section 7 of the CLI specification:
- The "Read-only check before the commit (Windows)" row keeps Java only. It notes that Rust's `wasm32-wasip1` build has no check (section 5), and says the suite tests the read-only payload case for C, Go and Rust.
- The "Permissions kept on replacement, `0644` default" row names Java and Swift only. It notes that Go and native Rust behave like C, and says the suite tests this for C, Go and Rust.
- The "As of" date of the section becomes the date of the change.

Item 1 of section 8 keeps Java and Swift for the read-only check and the permissions. For Rust, it keeps the write-through renames and the Windows same-file check only. In section 6, the list of CLI tests needs no change.

`ports/reimplementations/rust/README.md` lists no such difference in its "Differences from the C library" section, so it gains nothing. Its doc comments in `lib.rs` and in the CLI's module comment are updated. `CHANGELOG` gets one line under "Development".

## Risks / Trade-offs

- [A file that `set_permissions` cannot change (for example on a network file system or FAT mounted on Linux)] → The creation fails and the file is deleted. The run then fails with `Error: cannot create <path> (temporary file)`, like C after a failed `fchmod`. This is preferred to a silently wider mode.
- [The bits are read at temporary file creation, so a `chmod` of the old file during a long encryption is missed] → This is the C behaviour. The window is the duration of the run, and the specification ties the bits to the file being replaced, not to a moment.
- [The `0644` default narrows the mode of new outputs compared with today's `0666` minus the umask, for users with a umask of `002` (new files `0664` today, `0644` after)] → This is the specified default, shared by C and Go. A group needing write access can `chmod` once, and later `--force` runs keep that mode.
- [Windows CI coverage: the read-only paths only run on Windows] → The cargo and interop runs on Windows are tasks of their own. The Unix paths are run in WSL.

## Migration Plan

None: this is a host tool for development and tests, with no persisted state. Users who relied on outputs being group-writable under a umask of `002` see `0644` files (see Risks).

## Implementation notes

- The Go README listed the Rust tool as replacing read-only payload files and keeping no permission bits: its
  "Differences" bullet now says that the C, Go and Rust tools behave alike on these points (not in the tasks, found by
  the search of task 5.2 extended to the other port READMEs).
- The interop test of the default permissions runs the CLI under the umask 000, as task 4.3 says: under the usual
  umask 022, `0666` and `0644` give the same files, so the test would not fail on the code before the change. For the
  same reason, the interop symbolic link test passes on the old Rust build in WSL; the cargo test of 2.3 fails there.
- The permission and read-only tests of the suite share one skip helper, `_skip_unless_c_file_handling()`, which
  skips the WASI builds with the reason of section 5 and the Java and Swift builds with that of section 7.
