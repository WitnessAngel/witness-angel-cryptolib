## Why

Review finding JV-1 (P3), found on 2026-12-27 while implementing `write-cli-outputs-through-temporary-files` and `refuse-colons-in-windows-output-names`, and recorded in CLI specification §7: the Java host tools (`ports/bindings/java/flightbox-host-tools/`) miss three fixes that the C, Rust and Go tools now have, or are plain bugs.

- **Read-only leftover temporary file.** With `--force --format flightbox` on Windows, `FlightboxFileCliOutput` deletes a leftover `<flightbox file>~` with `Files.delete` without testing its read-only attribute. CLI specification §3.6 applies the read-only rule to that file, and the other tools refuse it with `Error: cannot replace <flightbox file>~ (read-only file)`. (`Files.delete` may itself fail on a read-only file, which then gives a generic failure; a task checks which.)
- **Colons in output basenames.** The Java tool has no check of its own for CLI specification §3.3, step 3. `-o ab:c` fails at creation with `Error: cannot create <path>`, since `Paths.get` refuses such a name, instead of `Error: invalid output basename`. The drive-relative `-o C:clip` is accepted, writing into the current directory of drive `C:`, where every other port refuses it.
- **Driver `--chunk-size`.** `FlightboxTestDriver` parses `--chunk-size` as an unsigned 64-bit value but compares and casts it as a signed one. 2^64 − 1 throws (stack trace, exit 1), 2^63 sends zero-byte chunks forever, and 2^63 + 5 gives 5-byte chunks instead of one chunk. CLI specification §8, item 1, asks for this fix "whatever is decided".

## What Changes

- With `--force --format flightbox`, on Windows, the Java tool tests a leftover `<flightbox file>~` for the read-only attribute before deleting it, and refuses it with `Error: cannot replace <flightbox file>~ (read-only file)`, exit 1, the file kept.
- On Windows, the Java tool refuses an output basename whose last component holds `:` with `Error: invalid output basename`, exit 1, before reading the input or creating any file, as the other ports do.
- The Java driver compares the chunk size as an unsigned value: any value at least the payload length gives one chunk.
- CLI specification §7 loses its rows for the read-only leftover, the colons and the `--chunk-size` bug; §8, item 1, no longer lists them.

The other Java divergences of §7 (read-only check and permissions of the cryptainer formats, directory flush, temporary files without `--force`, write-through renames) remain open point 1 of §8, which needs a decision of its own: align Java and Swift, or relax the specification.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `java-flightbox-bindings`: requirements on the Windows output names and the read-only leftover temporary file of the Java encrypt-file tool, and on the chunk size of the Java test driver.

## Impact

- Code: `ports/bindings/java/flightbox-host-tools/src/main/java/org/witnessangel/flightbox/hosttools/FlightboxEncryptFileCli.java` (`FlightboxFileCliOutput`, the creation of the temporary file), `HostTools.java` (`buildCryptainerPath`, `buildFlightboxFilePath`), `FlightboxTestDriver.java` (`encryptChunks`).
- Tests: `HostToolsTest.java`, and the interop suite (`ports/reimplementations/c-language/tests/interop/`), whose Java skips for these cases go.
- Docs: `docs/flightbox_specifications/flightbox_cli_specification.md` §7 and §8, CHANGELOG.
- Order: independent. It follows the behaviour introduced by `write-cli-outputs-through-temporary-files` (D10) and `refuse-colons-in-windows-output-names`, both implemented.
