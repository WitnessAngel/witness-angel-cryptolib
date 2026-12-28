## Context

See proposal.md for the finding. In `ports/bindings/java/flightbox-host-tools/src/main/java/org/witnessangel/flightbox/hosttools/`:

- `FlightboxEncryptFileCli.FlightboxFileCliOutput`, when it creates the temporary file with `--force`, deletes a leftover with `Files.delete(temporary)` if `HostTools.pathIsTaken(temporaryPath)`. Its `renameOver()` already refuses a read-only flightbox file on Windows, through `DosFileAttributes.isReadOnly()` read without following links.
- `HostTools.buildCryptainerPath()` and `buildFlightboxFilePath()` remove a typed suffix and return null when nothing is left or what is left ends with `/` or `\`. The tool then prints `Error: invalid output basename`.
- `FlightboxTestDriver.encryptChunks()` takes the parsed `--chunk-size` as a `long` holding an unsigned value, and tests `chunkSizeArgument <= payload.length` before casting it to `int`.

The C, Rust and Go tools implement the first two points as `write-cli-outputs-through-temporary-files` (design D10) and `refuse-colons-in-windows-output-names` (design D1) specify them.

## Goals / Non-Goals

**Goals:**
- The Java tool gives the lines and exit codes of the other ports for these three cases, so that the interop suite runs them for Java too.

**Non-Goals:**
- The other Java divergences of §7, open point 1 of §8.
- The Swift tool, which runs on macOS and Linux only, where neither Windows point applies.

## Decisions

### D1. Read-only check of the leftover, as for the flightbox file

The test that `renameOver()` makes on the final path is moved into a helper, `isReadOnlyRegularFile(Path)`: it reads `BasicFileAttributes` and `DosFileAttributes` without following links, and is false on POSIX systems or when the file is missing. The creation of the temporary file calls it on the leftover before `Files.delete`. When it is true, the tool prints `Error: cannot replace <flightbox file>~ (read-only file)`, and the run fails before the encryptor writes anything, the leftover untouched. `renameOver()` calls the same helper.

### D2. Colons, in the path builders

`buildCryptainerPath()` and `buildFlightboxFilePath()` return null on Windows when the last component of what is left (after the last `/` or `\`) holds `:`, which gives `Error: invalid output basename`. Windows is detected as the rest of the tool does (`!isPosix()`, or `File.separatorChar == '\\'`). The test comes before any `Paths.get`, so the `InvalidPathException` of `ab:c` is never reached, and `C:clip` is refused like `ab:c`. The other ports put the same test in the same functions.

### D3. Unsigned chunk size

`encryptChunks()` tests `chunkSizeArgument != 0 && Long.compareUnsigned(chunkSizeArgument, payload.length) <= 0` before the cast. Any other non-zero value gives one chunk of the whole payload, as in Go. The parsing is unchanged: it accepts values up to 2^64 − 1.

### D4. Tests

- `HostToolsTest.java`: the path builders refuse `ab:c`, `dir\ab:c`, `C:clip` on Windows and accept `C:\dir\clip`; on POSIX systems they accept `ab:c`. The read-only helper is true for a read-only file and false for a writable one, a directory and a missing path, on Windows.
- `TestDriverBatchTest.java`, or a driver test: `--chunk-size` 2^63, 2^63 + 5 and 2^64 − 1 each give one chunk, the cryptainer being identical to that of `--chunk-size 0`.
- Interop suite: remove the Java skips of `test_output_basename_naming_a_data_stream_is_refused`, of `test_forced_flightbox_run_keeps_a_read_only_leftover_temporary_file`, and of the `--chunk-size` cases, if the suite has them (else add one to the driver parity tests).

## Risks / Trade-offs

- [The interop runs need a Java build of the tools on Windows, which was not available when JV-1 was found] → `build_and_test_java_bindings.sh` (tox `java_flightbox`) builds them; the suite finds them through `WA_FLIGHTBOX_C_BUILD_DIR`. If they still cannot be built on the host, the unit tests of D4 cover the logic, and the task records it.
