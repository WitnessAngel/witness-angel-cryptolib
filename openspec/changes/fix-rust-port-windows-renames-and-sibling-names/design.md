## Context

See proposal.md for the findings. In `ports/reimplementations/rust/wa_flightbox_host_tools/src/lib.rs`:

- `open_new_sibling_file()` tries `<path>.<label>-000` to `-999` with `create_new_output_file()` (`OpenOptions::create_new`). It goes on only after `ErrorKind::AlreadyExists`, and stops on any other error. `open_temporary_output_file()` (`tmp`) and `move_file_aside()` (`old`) use it.
- `replace_file()` is `std::fs::rename`. It is used by the forced commit (`CliOutput::commit`), by `move_file_aside()`, by the rollback of `commit_outputs()`, and by the forced rename of the flightbox file. The crate has `#![forbid(unsafe_code)]` and no Windows API dependency, which is why it does not call `MoveFileExW` as C and Go do (CLI specification §7, "Renames on Windows").
- `file_is_read_only()` refuses a read-only output before anything is moved (requirement "Read-only outputs of the host tools"). So `PermissionDenied` at the rename no longer means a read-only file. It means a file held by another process, or the transient hold of RS-PAR-1.

These are the measurements of the review, from a scratch build with diagnostic prints:

- The failing rename returns `ERROR_ACCESS_DENIED` (5). At that moment, both the source and the destination open with `DELETE` access and full sharing.
- An immediate retry and a retry after 20 ms still fail. A loop that retries every 10 ms succeeded in every case, after 136 to 1212 ms.
- The C and Go tools, which run the same sequence, never failed in 200 rounds.

## Goals / Non-Goals

**Goals:**
- A forced run on Windows succeeds when nothing really prevents the replacement, as with C and Go.
- A directory at a sibling name is skipped on Windows, as on POSIX systems and as under WASI, so the Rust tool follows CLI specification §3.6, step 1.
- The CLI specification and the README describe the Rust tools as they behave.

**Non-Goals:**
- Write-through renames on Windows. They stay an open point of §8, and the arbitration item of the report.
- A colon check in the `wasm32-wasip1` build. It stays an arbitration item; this change only documents the behaviour.
- The Go tools, which share RS-PAR-2 on Windows. The report records that.
- Any change of the error lines, or of the POSIX and WASI behaviour.

## Decisions

### D1. Bounded retry of replacing renames on Windows

On Windows only, `replace_file()` retries `std::fs::rename` when it fails with `ErrorKind::PermissionDenied`. It retries every 10 ms until 3 seconds have passed since the first attempt, then returns the last error. Any other error is returned at once. On other systems, the function is unchanged.

The longest wait measured was 1.2 s, so 3 s leaves a margin. The cost falls only on runs that would fail anyway: the destination or the source is held by another process without sharing for deletion, as in `test_forced_run_keeps_previous_outputs_locked_on_windows`. These runs now fail about 3 s later, with the same error line and the same rollback. The rollback's own `replace_file()` call also benefits from the retry, which makes "cannot restore the previous state" rarer.

Alternative considered: call `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, as C and Go do. This would need `unsafe` code or a Windows API crate. The tools crate forbids `unsafe` on purpose (CLI specification §7). Lifting that is the arbitration item of the report, and it would also settle write-through, so it is left out of this change.

Alternative considered: retry `rename_without_replacing()` too. It was not seen failing: the runs without `--force` passed in every round. Its hard link and deletion are not the failing call. It is left as it is, to keep the change to what was measured.

### D2. Existence test after `PermissionDenied` in the sibling-name search

This is the same rule as design D1 of the C change `fix-c-port-windows-sibling-names-and-suffix-spec`. When `create_new_output_file()` fails with `ErrorKind::PermissionDenied` on Windows, `open_new_sibling_file()` calls `std::fs::symlink_metadata()` on the name. If that succeeds, the name exists, and the search goes on to the next number. Otherwise the search stops, as today.

`symlink_metadata` does not follow a final symbolic link, so a link to nothing still counts as an existing name. A file pending deletion whose metadata can still be read is skipped too, which is what "whatever it names" asks for.

Alternative considered: treat every `PermissionDenied` as a taken name. Rejected: an unwritable directory would then make the search try all 1000 names before failing, and §3.6 asks it to stop at once.

### D3. Tests

- RS-PAR-2, unit tests in `src/lib.rs`:
  - an empty directory at `<path>.tmp-000` makes `open_temporary_output_file()` return `<path>.tmp-001`;
  - an empty directory at `<path>.old-000` makes `move_file_aside()` return `<path>.old-001`;
  - on every system, both directories are left unchanged.
- RS-PAR-2, interop: the case of the C change (empty directories at the first `.tmp-NNN` and `.old-NNN` names of both outputs, `--format cbor --force`, exit 0, names numbered `001` used, directories unchanged) runs for the Rust builds on Windows too. If the C change has not landed, this change adds the case, with the Go build skipped on Windows and a reason naming the report.
- RS-PAR-1, unit test in `src/lib.rs`, Windows only:
  - a destination held open by a thread of the test without sharing for deletion makes `replace_file()` fail with `PermissionDenied` after about 3 s, the files unchanged;
  - when the thread releases the file after 300 ms, `replace_file()` succeeds.
- RS-PAR-1, a stress test of the interop suite, Windows only: 100 rounds of "write outputs, read them, replace them with `--force`" for each enabled format, with no failure. It is marked slow if the suite has such a marker, else limited to the native builds. Before the fix it fails for the Rust build in most runs, measured at about 7% of rounds.

## Risks / Trade-offs

- [A held file now makes a forced run 3 s slower to fail] → This only happens on Windows, in runs that fail anyway, and the error line and the rollback are unchanged. The two locked-file interop cases take about 6 s more for the Rust build.
- [A hold longer than 3 s still fails the run] → The behaviour is then that of today: a clean rollback and `Error: cannot replace <path>`. The §7 note says that the retry is bounded.
- [The name is removed between the failed creation and `symlink_metadata`] → The search stops with the existing error and hint, as before the fix. Nothing is created or deleted.
- [The cause of RS-PAR-1 is outside the tool (antivirus, indexer), so its timing differs between hosts] → The stress test uses enough rounds to catch a 1% failure rate. The 3 s bound is a constant that can be raised later without a spec change, since the spec sets only "at least 2 seconds".
