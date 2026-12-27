## Why

The parity review of the Go port (`___REVIEW_PARITY_GO.md`, 2026-12-27, commit 95a53a33) found no security or interoperability fault. It found five quality findings whose correct behaviour is already fixed by the command-line specification, by the C tools and by the Go OpenSpec spec, or that are documentation gaps:

- **GO-PAR-1 (P3, run).** On Windows, the search for a free `<path>.tmp-NNN` or `<path>.old-NNN` name of `wa_flightbox_encrypt_file_cli` stops when the name is taken by a directory. `os.OpenFile(O_CREATE|O_EXCL)` on an existing directory fails there with `syscall.EISDIR` ("is a directory"), which does not match `fs.ErrExist`, and `openNewSiblingFile()` (`internal/hosttools/host_tools.go:79-91`) only goes on after `fs.ErrExist`. CLI specification §3.6, step 1, says the search goes on when the name exists, "whatever it names". Measured on Windows 11 with Go 1.27.4: a directory `rec.bin.crypt.cbor.payload.tmp-000` makes `--format cbor rec.bin` fail with `Error: cannot create rec.bin.crypt.cbor.payload (temporary file)` and exit 1, the same with a directory at the cryptainer `.tmp-000` and `--bundle`, and a directory at `rec.bin.crypt.cbor.payload.old-000` makes `--force` fail with `Error: cannot replace rec.bin.crypt.cbor.payload`. A regular file at those names gives `001` and exit 0. This is C-PAR-1 of the C review, in Go.
- **GO-PAR-2 (P3, run).** On Windows, `fileIsReadOnly()` (`internal/hosttools/output_files_windows.go`) uses `os.Stat`, which follows a symbolic link. A symbolic link at the cryptainer path to a read-only file makes `--force --bundle` fail with `Error: cannot replace rec.bin.crypt.cbor (read-only file)`, and a symbolic link at `<flightbox file>~` to a read-only file makes `--force --format flightbox` fail the same way. The C tool (and the Rust tool, by reading) tests the attributes of the link itself, replaces the link and exits 0, as CLI specification §3.6, step 2, and §3.4, step 7, ask (a link is replaced or removed, never followed).
- **GO-PAR-3 (P3, read).** The requirement "Output file names" of `go-flightbox-encryptor` lists only `.crypt`, `.crypt.json` and `.crypt.cbor` as the typed suffixes the tool strips. CLI specification §3.3 and the code (`isOutputStem()`, `NormalizeCryptainerBasename()`) also strip `.flightbox`, in any letter case and for every format. The spec is behind the code (C-PAR-2 of the C review, in Go).
- **GO-PAR-4 (P3, read).** The Go README says that "a map with a key starting with `$`" is refused as an Extended JSON keyword map, where the code refuses only a single-key map whose key is one of the eight keywords of the profile format specification §5.4 (residue of GO-5). It also names only `NewInlineEncryptor` and `NewOffloadedEncryptor` where `NewFlightboxFileEncryptor` takes the same options.
- **GO-PAR-5 (P3, run).** Two rows of CLI specification §7 are wrong for Go. "Error locations" names only C and Swift, so by the header of §7 Go would truncate locations to 255 bytes like C; Go (and Rust, by reading) prints them whole (a 612-byte location measured with `load-profile`, where C prints 252 bytes). "Names that are not valid Unicode" says "C and Go keep such an output basename as given", where Go refuses such arguments on every system, as the row above it says.

## What Changes

- On Windows, when an exclusive creation of a sibling name fails with "is a directory" or "access denied" and the name exists (`os.Lstat` succeeds, a directory included), the host tools treat the name as taken. The sibling-name search then goes on to the next number. A name that does not exist, or a directory that cannot be written, still stops the search.
- On Windows, the read-only test of the host tools reads the attributes of the name itself, a symbolic link not being followed, and a directory never being read-only, as in the C and Rust tools.
- A new requirement, "Flightbox suffix stripped from tool basenames", completes the list of requirement "Output file names" with `.flightbox`.
- The requirement "Search for free sibling names" names directories, on every system, with a scenario for them.
- A new requirement, "Read-only test of the link itself on Windows", with scenarios for a link at the cryptainer path and at the leftover `<flightbox file>~`.
- Docs: Go README (the `$` sentence and the constructors that take the options), CLI specification §7 (the two rows), CHANGELOG.

No format, API or status change.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `go-flightbox-encryptor`: the sibling-name search of the file encryption tool when the name is a directory, the read-only test on Windows when the output or leftover name is a symbolic link, and the typed suffixes stripped by the tool.

## Impact

- Code: `ports/reimplementations/go/internal/hosttools/host_tools.go` (`openNewSiblingFile()`), `internal/hosttools/output_files_windows.go` and `output_files_posix.go` (a helper deciding whether a failed creation means "name taken", and `fileIsReadOnly()`).
- Tests: `internal/hosttools/host_tools_test.go`, `cmd/wa_flightbox_encrypt_file_cli/encrypt_file_cli_output_files_test.go` and `encrypt_file_cli_flightbox_file_test.go`, and the interop suite (`ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`).
- Docs: `openspec/specs/go-flightbox-encryptor/spec.md` (through this change's delta), `ports/reimplementations/go/README.md`, `docs/flightbox_specifications/flightbox_cli_specification.md` §7, CHANGELOG.
- Order: independent of the pending changes. If `fix-c-port-windows-sibling-names-and-suffix-spec` lands first, its interop case for directories at the sibling names skips Go on Windows; this change removes that skip. If this change lands first, it adds the case itself.
