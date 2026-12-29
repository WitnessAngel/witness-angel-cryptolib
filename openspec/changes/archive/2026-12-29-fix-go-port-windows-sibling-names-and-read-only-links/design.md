## Context

See proposal.md for the findings. In `ports/reimplementations/go/internal/hosttools/`:

- `openNewSiblingFile()` (`host_tools.go`) tries `<path>.<kind>-000` to `-999` with `openOutputFileWithPermissions(siblingPath, false, ...)`, an `os.OpenFile(O_WRONLY|O_CREATE|O_EXCL)`, and goes on only when the error matches `fs.ErrExist`. `OpenTemporaryOutputFile()` (`tmp`) and `MoveFileAside()` (`old`) use it.
- On Windows, Go's `syscall.Open` turns the `ERROR_ACCESS_DENIED` that `CreateFile(CREATE_NEW)` gives for an existing directory into `syscall.EISDIR` (probed on Windows 11 with Go 1.27.4: `is a directory`, `errors.Is(err, fs.ErrExist)` false). A file pending deletion, or a directory where the user may not create files, gives `ERROR_ACCESS_DENIED`, which matches `fs.ErrPermission`. On POSIX systems, `O_EXCL` gives `EEXIST` for a directory, so only Windows is affected.
- `fileIsReadOnly()` (`output_files_windows.go`) is `os.Stat(path)`, not a directory, and no write bit in `Mode().Perm()`. `os.Stat` follows a symbolic link, so the attributes of its target are tested. `FileIsReadOnly()` is called by the encrypt-file tool for the outputs it replaces with `--force` (`commitOutputs()`), for the leftover `<flightbox file>~` (`newFlightboxFileOutput()`) and for the flightbox file (`renameFlightboxFile()`). The POSIX version returns false.
- The C tool tests the link itself (`GetFileAttributesW`, read-only and not a directory), and so does the Rust tool (`symlink_metadata` and the attributes).

## Goals / Non-Goals

**Goals:**
- A name taken by a directory is skipped on Windows as on POSIX systems, so the Go tool follows CLI specification §3.6, step 1, as the C tool does after `fix-c-port-windows-sibling-names-and-suffix-spec`.
- A symbolic link at an output or leftover name is replaced or removed with `--force` whatever its target, as in the C tool.
- The Go OpenSpec spec states the typed suffixes the tool already strips, and the README and CLI specification §7 say what the Go code does.

**Non-Goals:**
- Deleting an empty directory at `<flightbox file>~` with `--force` (`os.Remove` in `newFlightboxFileOutput()`): the ports differ there and the behaviour is to be decided first (C-PAR-3, listed in the report as needing arbitration).
- Truncating error locations to 255 bytes like C. Only §7 is corrected; whether §2.4 should ask every port to truncate is to be decided.
- Any change of the error lines, or of the exclusive-creation semantics on POSIX systems.

## Decisions

### D1. Existence test after a refused creation on Windows

A new unexported function, `siblingNameIsTaken(path string, err error) bool`, decides whether `openNewSiblingFile()` goes on. It is true when `errors.Is(err, fs.ErrExist)`. On Windows (in `output_files_windows.go`), it is also true when the error is `syscall.EISDIR` or matches `fs.ErrPermission` (`ERROR_ACCESS_DENIED`) and `os.Lstat(path)` succeeds. On POSIX systems (in `output_files_posix.go`), only `fs.ErrExist` counts. This mirrors D1 of the C change: a directory, or a file pending deletion whose name can still be read, is skipped; an unwritable directory, where the name does not exist, stops the search at once. `os.Lstat` does not follow a symbolic link, so a link to nothing stays a taken name, as today.

Alternative considered: treat every `EISDIR` and `fs.ErrPermission` as taken. Rejected, because an unwritable directory would then try all 1000 names before failing, and the spec asks the search to stop on any other failure.

Alternative considered: `os.Lstat` first, then the creation. Rejected: it adds a call on every name and a race, where the creation already tells when the name is free.

### D2. Read-only test of the name itself on Windows

`fileIsReadOnly()` on Windows uses `os.Lstat(path)` and reads the raw attributes (`information.Sys().(*syscall.Win32FileAttributeData).FileAttributes`): true when `FILE_ATTRIBUTE_READONLY` is set and `FILE_ATTRIBUTE_DIRECTORY` is not. A symbolic link then reports its own attributes, as `GetFileAttributesW` does in C. A link with the read-only attribute itself is still refused, as in C. The raw attributes are read rather than `Mode()`, because Go gives a symbolic link to a directory `ModeSymlink` without `ModeDir` (`os/types_windows.go`), so `IsDir()` would not exclude it, where its attributes carry `FILE_ATTRIBUTE_DIRECTORY` and C does not see it as read-only.

Alternative considered: keep `os.Stat` and test `Lstat` only for links. Rejected: two calls, and still a different rule from C and Rust.

### D3. Spec text only for the suffixes

`isOutputStem()` and `NormalizeCryptainerBasename()` already strip `.crypt.json`, `.crypt.cbor`, `.crypt` and `.flightbox`, in any letter case, for every format. The change only adds the requirement "Flightbox suffix stripped from tool basenames", as the C change does, because rewriting "Output file names" in place is simpler to read but this keeps the two port specs alike. The library test `flightbox/files_test.go` covers `Clip.FLIGHTBOX` with WA-CBOR, but the host tools have their own `NormalizeCryptainerBasename()` (`internal/hosttools/cryptainer_files.go`), and neither `TestCryptainerPathsFollowTheNamingOfTheSpecification` nor the CLI tests (which use `-o out.FLIGHTBOX` only with `--format flightbox`) cover `.flightbox` with another format. A unit test and a CLI test pin the behaviour.

### D4. Documentation

- Go README: the sentence on `$` keys says that a single-key map whose key is one of the eight Extended JSON keywords of the profile format specification §5.4 gives `ErrInvalidProfile`, other `$` keys being accepted; the sentences on options name `NewFlightboxFileEncryptor` with the two other constructors.
- CLI specification §7: the row "Error locations" says that Go and Rust print locations whole; the row "Names that are not valid Unicode" names C only as keeping such a basename, Go refusing the argument like Rust.
- CHANGELOG, Development section: the two Windows fixes of the Go tool.

### D5. Tests

- Unit (`internal/hosttools/host_tools_test.go`): an empty directory at `<path>.tmp-000` makes `OpenTemporaryOutputFile()` return `<path>.tmp-001`, forced or not, and an empty directory at `<path>.old-000` makes `MoveFileAside()` use `.old-001`; the directories are unchanged. It fails on Windows today and passes on POSIX.
- Unit (same file): `FileIsReadOnly()` is false for a symbolic link to a read-only file on Windows, skipped when links cannot be created. It fails on Windows today.
- Unit: `BuildCryptainerPath("clip.FLIGHTBOX", cbor)` gives `clip.crypt.cbor`, and `clip.crypt.json` for WA-JSON; CLI: `-o clip.flightbox --format cbor` writes `clip.crypt.cbor` and `clip.crypt.cbor.payload` only. They pass today.
- CLI (`encrypt_file_cli_output_files_test.go`, `encrypt_file_cli_flightbox_file_test.go`): directories at the three first sibling names with `--format cbor --force`; a link at the cryptainer path to a read-only file with `--force --bundle`, and a link at `<output>.flightbox~` to a read-only file with `--force --format flightbox`, on Windows, skipped when links cannot be created.
- Interop (`test_c_flightbox_cli_files.py`): the case for directories at the first `.tmp-NNN` and `.old-NNN` names runs for the Go build on Windows (added by the C change, or by this one).

## Risks / Trade-offs

- [A race in which the directory is removed between the creation and `os.Lstat` stops the search] → The run fails with the existing error and hint, as before the fix. Nothing is created or deleted.
- [Some Windows filesystems report no attributes through `Win32FileAttributeData`] → `os.Lstat` on Windows always fills it from `GetFileAttributesEx` or `FindFirstFile`; when the type assertion fails, the function returns false, as for a missing file, and the later replacement reports its own error.
- [Symbolic links need a privilege or developer mode on Windows] → The tests skip with a reason when `os.Symlink` fails, as `TestSiblingNamesTakenByDanglingLinksAreSkipped` does.
