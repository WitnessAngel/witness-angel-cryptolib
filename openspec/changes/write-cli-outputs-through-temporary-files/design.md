## Context

See proposal.md (Why) for the two findings. The three tools have the same structure, the Go and Rust tools following the C one function by function.

**Cryptainer formats.** An output is a `wa_cli_output_t` (C, `tools/wa_flightbox_encrypt_file_cli.c`), a `CliOutput` (Rust, `src/bin/wa_flightbox_encrypt_file_cli.rs`) or a `cliOutput` (Go, `cmd/wa_flightbox_encrypt_file_cli/main.go`). It has a final path, a temporary path and an `is_created` flag. Its creation (`wa_cli_output_open`, `CliOutput::open`, `cliOutput.open`) depends on `--force`:
- without `--force`, it calls `wa_tool_open_output_file(final_path, 0)` (`OpenOptions::create_new`, `O_EXCL`). The file is written at its final path, and an output that appeared during the run fails the creation with `Error: cannot create <path> (existing file?)`;
- with `--force`, it calls `wa_tool_open_temporary_output_file(final_path, ...)` (Rust `open_temporary_output_file`, Go `hosttools.OpenTemporaryOutputFile`). These go through `wa_tool_open_new_sibling_file(path, "tmp", ...)`, which tries `<path>.tmp-000` to `<path>.tmp-999` with exclusive creation. They stop at the first error other than an existing name. A failure gives `Error: cannot create <path> (temporary file)` and the hint `the <path>.tmp-NNN files left by interrupted runs can be deleted`.

The commit (`wa_cli_commit_outputs`, `commit_outputs`, `commitOutputs`) does nothing without `--force`. With `--force`, it does the following:
1. it checks for read-only files (Windows), in C and Go only, until the align change adds the check to Rust;
2. it moves the previous payload file aside (`wa_tool_move_file_aside`);
3. it renames the payload file, then the cryptainer file, with `wa_tool_replace_file` (`rename()`, or `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`);
4. on failure, it rolls back.

In every case, it then calls `wa_tool_sync_directory_of_file(cryptainer path)`. A failure of that call prints `Error: cannot synchronize the directory of <path>`, and the run exits 1 with the outputs kept. On failure, `main` deletes what `is_created` still marks (`wa_cli_output_discard`, `CliOutput::discard`, `cliOutput.discard`).

**`--format flightbox`.** The library writes `<flightbox file>~`, created exclusively at its first write, with or without `--force`. The tool then renames it:
- without `--force`, without replacing a file: C `wa_tool_rename_without_replacing` (`wa_tool_common.c`), which returns 0, 1 for an existing destination, or -1. Rust does this inline in `FlightboxFileOutput::rename` (`std::fs::hard_link`, then `remove_file`, else a check then `std::fs::rename`), and Go uses `hosttools.RenameWithoutReplacement` (`rename_without_replacement_*.go`, an error matching `fs.ErrExist`);
- with `--force`, with `replace_file`.

The directory is then synchronized with the same helper as above. This path already gives the guarantee of C-12 part 1: an interrupted run leaves `~`, never a partial flightbox file.

**Directory synchronization.**
- C `wa_tool_sync_directory_of_file` (`wa_tool_common.c:492-517`) returns -1 when `open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC)` fails (`:508-511`), and accepts `EINVAL` from `fsync` only.
- Rust `sync_directory_of_file` (`lib.rs:182-199`) propagates the error of `File::open(directory_path)?`.
- Go `syncDirectoryOfFile` (`internal/hosttools/output_files_posix.go:27-38`) returns the error of `os.Open`.

A directory with the permissions `0300` lets the tools create, rename and stat files in it, but not open it for reading. On Linux and macOS, `open(O_RDONLY)` of a directory needs read permission.

## Goals / Non-Goals

**Goals:**
- One commit path for the cryptainer formats, with and without `--force`. Only the rename call, the moving aside of the previous payload file and the read-only check depend on `--force`.
- Reuse in each port the rename without replacement that flightbox files already use, so that both output paths have the same rule and the same messages.
- Leave nothing created by a failed run, as today, the new rename failures included.

**Non-Goals:**
- Deleting temporary files on a signal, or reclaiming old ones at the next run.
- Changing the flightbox file path, apart from the directory synchronization of D6.
- Java and Swift, the test drivers and the library file helpers (proposal, out of scope).

## Decisions

### D1. Temporary names: `<final path>.tmp-NNN`, with or without `--force`

`wa_cli_output_open` (and its Rust and Go counterparts) always calls the temporary file helper. The naming is that of section 3.6, step 1: the first number from `000` to `999` whose exclusive creation succeeds, in the directory of the output, so that the rename stays on one file system. For example, `rec.bin.crypt.json.payload.tmp-000` and `rec.bin.crypt.json.tmp-000`. A failure gives `Error: cannot create <final path> (temporary file)` and the hint line, with or without `--force`. The ` (existing file?)` variant goes away: the creation of a temporary file never fails because of the final path.

Alternatives:
- A fixed `~` suffix, as for flightbox files. Rejected: `x.crypt.json~` is the name of the savegame of wacryptolib's encryption pipeline (change `keep-unfinished-cryptainers-for-recovery`). A leftover would pass for an unfinished cryptainer, or be purged as a stale savegame. A fixed name would also block the next run until deleted.
- A random or process-id component. Rejected: C-12 part 2 was closed with the fixed `000`-`999` scheme and the hint (`daef373`). Predictable names are easier to find and delete: `ls -- *.tmp-[0-9][0-9][0-9]`.
- Hidden names (`.<name>.tmp-NNN`). Rejected: harder for users to find, and a second naming scheme.

### D2. Exclusive final rename, per platform

Without `--force`, the commit renames each temporary file with the existing helper of the port:
- **C**: `wa_tool_rename_without_replacing`. On Linux, `renameat2()` with `RENAME_NOREPLACE`; on Apple systems, `renamex_np()` with `RENAME_EXCL`. Where those are refused (`EINVAL`, `ENOSYS`, `ENOTSUP`), `link()` then `unlink()`; and where hard links are refused (`EPERM`, `ENOTSUP`, `ENOSYS`), `lstat()` then `rename()`. On Windows, `MoveFileExW()` with `MOVEFILE_WRITE_THROUGH` and without `MOVEFILE_REPLACE_EXISTING`.
- **Go**: `hosttools.RenameWithoutReplacement`, through the `renameWithoutReplacement` variable of `main.go`, which the tests replace. It uses the same calls, through `golang.org/x/sys`.
- **Rust**: a new `rename_without_replacing(source, destination) -> std::io::Result<()>` in `wa_flightbox_host_tools/src/lib.rs`, moved out of `FlightboxFileOutput::rename` unchanged: `std::fs::hard_link`, then `std::fs::remove_file` of the source, on every system (`CreateHardLinkW` on Windows). If the source cannot be removed, the new link is removed and the error returned. Where the link fails for another reason than an existing destination, a `symlink_metadata` check then `std::fs::rename`. An existing destination gives `ErrorKind::AlreadyExists`. The crate keeps `#![forbid(unsafe_code)]`, so it has no `renameat2` (section 7 already records this for flightbox files). `FlightboxFileOutput::rename` then calls the helper. The CLI calls it through a `rename_without_replacing_of_commit` wrapper, which the unit tests make fail, as `replace_file_of_commit` does.

Messages: an existing destination gives `Error: <path> already exists (use --force to overwrite it)`; any other failure gives `Error: cannot rename <temporary file> to <path>`. Flightbox files already use both. With `--force`, the renames keep `wa_tool_replace_file` and `Error: cannot replace <path>`.

Alternatives:
- Keep the exclusive creation at the final path, and write elsewhere. That is the same as this decision.
- Reserve the final name with an empty file created exclusively at the start, then rename over it. Rejected: an interrupted run would leave an empty file at the final name, which the decision forbids, and which would block the next run.
- A check then a plain rename everywhere. Rejected: it leaves a race on every file system, where the calls above have none.

### D3. Name collisions

- **A leftover `.tmp-NNN`** (an earlier interrupted run): the next number is used, and the leftover is not touched. When the 1000 names of the payload file are taken, the run fails before the payload is read (in C, before the encryptor is created; in Rust and Go, just after). When those of the cryptainer file are taken, it fails after the encryption, and the payload temporary file is deleted. No file is left in either case.
- **A final path that appeared during the run** (without `--force`): the rename refuses it, and the file is left as it is. If it is the payload file, nothing was renamed: both temporary files are deleted. If it is the cryptainer file, the payload file was renamed already. The rollback of D4 deletes it from its final path, where this run put it.
- **A symbolic link at a final path** (without `--force`): step 4 of section 3.4 follows links, so a dangling link passes it. Then `RENAME_NOREPLACE`, `RENAME_EXCL`, `link()`, `MoveFileExW()` without replacement and the `lstat()` fallback all see the link itself, so the rename refuses it with the "already exists" line. Today the exclusive creation refuses it at creation, with `cannot create <path> (existing file?)`.
- **With `--force`**: unchanged. An existing output is replaced by the rename, and a symbolic link there is replaced by a regular file.

### D4. One commit for both modes

`wa_cli_commit_outputs` (and `commit_outputs`, `commitOutputs`) runs the same steps with and without `--force`:
1. With `--force` only: the read-only check (Windows), then the moving aside of an existing payload file.
2. Rename the payload temporary file, if any, then the cryptainer temporary file. Each rename is done without replacement unless `--force` is given (D2). `wa_cli_output_move_to_final_path` and `cliOutput.moveToFinalPath` take `is_forced`, and so does `CliOutput::commit` in Rust.
3. On failure, the existing rollback applies. The previous payload file is put back from `.old-NNN` when one was moved aside, which never happens without `--force`. Otherwise, the new payload file is deleted if it was renamed. If that deletion fails, the tool prints the existing `cannot restore the previous state` lines, without the line of a previous payload file, and deletes nothing.
4. On success, the `.old-NNN` file is deleted, if any, and the directory is synchronized (D6).

In Rust, the early `if !arguments.is_forced { return false; }` of `commit_outputs` goes. Without `--force`, the payload file can now be at its final path when the cryptainer rename fails, so the rollback must run. `CliOutput.temporary_path` is then set for every output, and its doc comments and those of `wa_cli_output_t` and `cliOutput` no longer say "with `--force` only".

Alternative: check that the cryptainer path is free before renaming the payload file. Rejected as a guarantee, because the check would leave a window. It could only be an optimization, and it is not needed: the rollback covers the case.

### D5. Permissions of the temporary files

Without `--force`, a temporary file gets the default permissions, `0644` narrowed by the umask. It never gets those of a file found at the final path: there is none at step 4, and one that appears later is refused at the rename. The temporary file helpers therefore take the mode:
- C: `wa_tool_open_temporary_output_file(final_path, is_forced, &temporary_path)`. The `lstat` and `fchmod` of the replaced file are done only when `is_forced` is set;
- Go: `hosttools.OpenTemporaryOutputFile(finalPath, isForced)`;
- Rust: `open_temporary_output_file(final_path, is_forced)`. After the align change (D7), it passes `is_forced.then(|| permissions_of_replaced_file(final_path)).flatten()` to `open_new_sibling_file`.

A rename, or a hard link followed by `unlink()`, keeps the inode and its permission bits. So outputs that replace nothing are `0644` with and without `--force`, as section 3.6, step 2, states.

### D6. A directory that cannot be opened is nothing to synchronize

In each helper, a failure to open the directory because of its permissions counts as success, like `EINVAL` from `fsync`:
- C: in `wa_tool_sync_directory_of_file`, `open()` failing with `errno` `EACCES` or `EPERM` returns 0;
- Rust: in `sync_directory_of_file`, `File::open(directory_path)` failing with `ErrorKind::PermissionDenied` returns `Ok(())`. The standard library maps both `EACCES` and `EPERM` to that kind;
- Go: in `syncDirectoryOfFile`, `os.Open` failing with an error matching `fs.ErrPermission` returns nil. `syscall.Errno.Is` maps both `EACCES` and `EPERM` to it.

Every other failure still gives `Error: cannot synchronize the directory of <file>` and exit 1, with the outputs kept: other open errors, and `fsync` errors other than `EINVAL`. No warning is printed, as the maintainer decided: the tool cannot do better, and the file contents are flushed already. The fix is in the shared helpers, so it covers every format, `--format flightbox` included. In Go, `flightbox.EncryptToFiles` also calls `hosttools.SyncDirectoryOfFile`, and so stops failing (and deleting its complete outputs) in such a directory. Its doc comment says so.

Alternatives:
- A `Warning:` line with exit 0 for any directory sync failure (the other option of the review). Rejected by the maintainer.
- Opening the directory with `O_PATH` or `O_SEARCH` to get a descriptor without read permission. Rejected: `fsync` on an `O_PATH` descriptor fails with `EBADF` on Linux, and `O_SEARCH` is not available everywhere.

### D7. Built on `align-rust-cli-cryptainer-file-handling`

That change is to be implemented first. It gives `wa_flightbox_host_tools/src/lib.rs` these items:
- `DEFAULT_OUTPUT_PERMISSIONS`, `permissions_of_replaced_file`, `create_new_output_file` and `file_is_read_only`;
- an `open_new_sibling_file` that takes the permissions to give;
- a read-only check at the start of `commit_outputs`, under `arguments.is_forced`.

This change builds on them:
- `open_temporary_output_file` gains `is_forced` (D5), and passes `None` without it;
- the read-only check stays first in `commit_outputs`, still under `--force` only: without `--force`, nothing is replaced;
- the tests of the align change still hold: `0644` outputs with and without `--force` under the umask `000`, and the read-only refusals before anything moves. Its D3 rule that `main` discards both temporary files after a refusal now applies to runs without `--force` too.

If this change were implemented first, its Rust part would pass no permissions. The align change would then add them in `open_temporary_output_file` only, as its D1 describes. The tasks below assume the align change first.

### D8. Interrupted runs

No signal handler is installed. Handlers that delete files are the least portable choice: Windows console control handlers run in another thread, and the WASI build has no signals. They cannot run on SIGKILL or a power loss, and could delete a file that another process has just created at that name. Instead, a file at a final path is only ever created by a rename (or a hard link) of a complete, flushed file. An interruption can leave:
- `<final path>.tmp-NNN` files, complete or partial, which can be deleted. After an interrupted `link()` then `unlink()`, a `.tmp-NNN` name can also be a second name of a complete output. Deleting it is harmless then too;
- with `--force`, `<payload file>.old-NNN`, the previous payload file. If the payload path is empty, it is to be renamed back;
- with `--format flightbox`, `<flightbox file>~`, an unfinished recording that wacryptolib lists and can decrypt;
- in the window between the two renames of the commit, a few system calls long: the new payload file at its final path, without its cryptainer file (still at `.tmp-NNN`), or with `--force` next to the previous cryptainer file. Before the payload rename, with `--force`, the previous cryptainer file can also be left with its payload file at `.old-NNN`. The CLI specification states this.

### D9. Tests

- **Interop suite** (`ports/reimplementations/c-language/tests/interop/`). A `start_cli` method of the build class in `c_flightbox_interop_support.py` starts the tool with stdin as a pipe and stdout and stderr as files, without waiting. The tests stop it with the existing `_kill_process_tree`. The new tests use `-` as input with `-o out`, so they work on every system and for the `wasm32-wasip1` builds under Node.js. They run for C, Go and Rust; Java and Swift are skipped, naming section 7. The tests:
  - an interrupted run, with and without `--force`, in each document format: write a chunk, wait until the payload's `.tmp-000` exists, kill, then check the final paths and that every new name ends with `.tmp-` and three digits;
  - an output appearing during the run: create `out.crypt.json` while the tool waits for input, close stdin, then check the "already exists" line, the file unchanged, and no other new file;
  - a dangling link at the cryptainer path without `--force` (POSIX, or Windows when symbolic links can be created);
  - `test_forced_run_without_free_temporary_name_tells_leftovers_can_be_deleted`, run without `--force` too;
  - a `0300` output directory, POSIX only, skipped when running as root, who can open it anyway;
  - in `test_flightbox_file_interop.py`: the interrupted flightbox file, and the `0300` directory with `--format flightbox`.
- **Rust**:
  - unit tests in the CLI binary next to `a_failed_commit_puts_the_previous_payload_file_back`: a commit without `--force` whose cryptainer rename fails (injected), which deletes the renamed payload file, and one whose payload file cannot then be deleted, which deletes nothing and lists the files;
  - integration tests in `tests/encrypt_file_cli_output_files.rs`: no `.tmp-NNN` left after a run without `--force`, and a leftover `.tmp-000` left alone;
  - a Unix unit test in `lib.rs`: `sync_directory_of_file` is `Ok` for a file of a `0300` directory. The test returns early when that directory can be opened anyway (running as root), since the crate cannot call `geteuid` without unsafe code;
  - unit tests of `rename_without_replacing`: an existing file, a dangling link, and success.
- **Go**:
  - `cmd/wa_flightbox_encrypt_file_cli` tests through the existing failure injection: a cryptainer rename failure without `--force`, and the message change of `TestRejectedMetadataIsReportedBeforeAnyOutputIsCreated`;
  - an `internal/hosttools` test of `SyncDirectoryOfFile` in a `0300` directory, skipped as root.

### D10. A read-only leftover temporary flightbox file is refused before it is deleted (GO-2)

With `--force --format flightbox`, each tool deletes a leftover `<flightbox file>~` before creating its own, exclusively. On Windows:
- Go (`newFlightboxFileOutput`, `main.go`) calls `os.Remove`, which clears the read-only attribute and deletes the file. The read-only check of `renameFlightboxFile` only looks at the final path;
- C fails to delete the file (`_wremove`), then fails the exclusive creation, and reports a sink write failure of the library;
- Rust (`FlightboxFileOutput::create`) calls `std::fs::remove_file` and propagates its error, with no test of a read-only file.

Section 3.6 already applies step 3 (read-only files) to the temporary file. The three tools now test the leftover with their read-only helper (`wa_tool_file_is_read_only`, `file_is_read_only` from the align change, `hosttools.FileIsReadOnly`) before deleting it, and refuse it with `Error: cannot replace <flightbox file>~ (read-only file)`, exit 1, before the encryptor writes anything. The file is left as it is. In C, the check runs where the leftover is deleted, before the library's first write. The check only applies on Windows; on POSIX systems, deleting a file depends on its directory, as for the other outputs. Section 3.6 names the message.

Alternative: keep C's sink write failure as the reference behaviour. Rejected: it names no file, and a user cannot tell it from a failing disk.

### D11. The search for a free sibling name goes on after "already exists" only (GO-3)

`wa_tool_open_new_sibling_file` (C), `open_new_sibling_file` (Rust) and `openNewSiblingFile` (Go) go on to the next number when the exclusive creation fails because the name is taken, as told by the creation itself:
- C: `errno == EEXIST` after `open(O_CREAT | O_EXCL)` or `_wopen(_O_CREAT | _O_EXCL)`, the CRT mapping `ERROR_FILE_EXISTS` and `ERROR_ALREADY_EXISTS` to `EEXIST`. `errno` is read right after the call, before anything that could change it;
- Rust: `ErrorKind::AlreadyExists`;
- Go: `errors.Is(err, fs.ErrExist)`.

Any other error stops the search, as today. The second check of the name (`wa_tool_file_exists`, `file_exists`, `FileExists`, all following links) goes. A symbolic link to nothing, a directory, or any other entry at `.tmp-NNN` or `.old-NNN` is then skipped like a regular file, and left as it is. The behaviour for an unwritable directory is unchanged: the first creation fails with `EACCES`, and the search stops. The same helper reserves the `.old-NNN` name of the moved-aside payload file, so the fix covers both. CLI specification section 3.6, step 1, says "fails because the name exists, whatever it names".

Alternative: test the name with `lstat()` in place of `stat()`. Rejected: it keeps a second system call, and a race between the two, for no gain.

## Risks / Trade-offs

- [On file systems with neither `renameat2`/`renamex_np` support nor hard links (FAT and exFAT mounted on Linux or macOS, some network file systems), the rename falls back to a check then a rename, and a file created between the two can be replaced. Today's exclusive creation has no such window.] → This is the rule of section 3.6 for flightbox files already, and the window is two system calls. `MoveFileExW` on Windows has none on any file system. The Rust tool, which has only hard links, has the window wherever hard links fail.
- [Leftover `.tmp-NNN` files now also come from interrupted runs without `--force`, and 1000 of them block the output.] → The hint names them, with or without `--force`, and section 3.4 says how to recognize them (C-12 part 2 decision).
- [In a directory that cannot be opened, the renames are not flushed by the tool, so a power loss just after a successful run can lose them.] → The maintainer's decision: the contents are flushed, and the user chose a directory the tool cannot open. File systems answering `EINVAL` have the same limit.
- [The messages of two cases change without `--force`: a temporary file that cannot be created, and an output that appears during the run.] → These are host tools for development and tests. The messages become those of `--force` and of flightbox files, and the CHANGELOG lists them.
- [On Windows, an indexer or antivirus holding the temporary file open can make the final rename fail, now also without `--force`.] → The run fails with `cannot rename`, and the rollback deletes what it created. That is the same as with `--force` today.
- [An interruption inside the commit can leave a payload file next to the wrong cryptainer, or alone (D8).] → The window is a few system calls, the cases are documented, and the files keep names the user can recognize.

## Migration Plan

None: host tools with no persisted state. Users who used to delete partial outputs after an interrupted run now delete `.tmp-NNN` files instead.

## Implementation notes

- **C exclusive creations on Windows.** The interop test of a symbolic link to nothing at a sibling name showed that
  `_wopen(_O_CREAT | _O_EXCL)` follows a dangling link on Windows: it created the link's target and wrote through
  it. `wa_tool_open_output_file_with_permissions` now creates files without `--force` with
  `CreateFileW(CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT)`, mapping `ERROR_FILE_EXISTS`/`ERROR_ALREADY_EXISTS` to
  `EEXIST`, `ERROR_ACCESS_DENIED` to `EACCES` and other errors to `ENOENT`, then `_open_osfhandle()`. The forced
  path keeps `_wopen(_O_TRUNC)`. Go and Rust already refused such links.
- **GO-2 refusal without a second error line.** The read-only leftover `~` is detected inside the output callback
  that the library calls at its first write, so the library then reports a sink failure in the context
  `cryptainer creation failed`. Each port records the refusal (C: `is_refused` of `wa_cli_flightbox_destination_t`;
  Go: the `isRefused` function returned by `newFlightboxFileOutput`; Rust: an `Rc<Cell<bool>>` shared with
  `FlightboxFileOutput`), prints `Error: cannot replace <path>~ (read-only file)` itself, and skips the status
  error line, so that stderr holds that line only, as design D10 asks.
- **Rust `rename_without_replacing`.** It is a hard link then the removal of the source, `AlreadyExists` being
  returned when the destination exists (by `symlink_metadata`, so a dangling link counts), with the existing
  check-then-rename fallback where hard links fail, as `FlightboxFileOutput::rename` did.
- **Interop tests.** The interrupted-run test waits (`_wait_for_any_path`) for the payload's `.tmp-000`, or, without
  `--force`, for the payload file itself, so that a tool writing at the final paths (the code before the change) fails
  the test instead of making it wait 60 s; it then stops the process tree with a new `stop_process()` helper of the
  support module; on Windows the stderr of the C
  tool is normalized from CRLF; the dangling link tests compare `os.readlink()` with the value read before the run
  (Windows adds a `\?\` prefix); the test of 3.4 named `test_dangling_link_at_an_output_path_is_refused_at_the_rename`
  is parametrized by output (cryptainer, payload); 5b.1's sibling test is `test_runs_skip_dangling_links_at_sibling_names`,
  parametrized with and without `--force`; the write-only directory tests decrypt with the
  `synthetic_all_payload_algos` profile of the corpus.
- **Swift, beyond the three ports of this change.** `tox -e swift_flightbox` (WSL) failed the forced variant of
  `test_runs_skip_dangling_links_at_sibling_names`, which runs for every port with `--force`: the Swift tool's
  `createNewSiblingFile()` (`HostFiles.swift`) stopped when a failed creation left nothing at the name by `stat()`,
  which follows links, so that a link to nothing at `.tmp-000` gave `Error: cannot create <path> (temporary file)`,
  GO-3 as C, Rust and Go had it. Its search now goes on when `open()` fails with `EEXIST`, as D11 asks of the three
  ports, rather than skipping the test for Swift with a new row of section 7. The Java tool passes the test as it is.
- **Observation, not changed.** The existence check of step 4 in C uses `_wstat64` on Windows, which may not follow
  every kind of reparse point like POSIX `stat()` follows links; the rename without replacement catches what it
  misses.

