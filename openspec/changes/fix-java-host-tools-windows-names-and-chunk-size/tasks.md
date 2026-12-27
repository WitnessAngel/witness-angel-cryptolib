## 1. Tests first

- [x] 1.1 Build the Java host tools on Windows (`build_and_test_java_bindings.sh`, tox `java_flightbox`) and record whether the interop suite can use them there. If it can, run `test_output_basename_naming_a_data_stream_is_refused` and `test_forced_flightbox_run_keeps_a_read_only_leftover_temporary_file` for Java with its skips removed, and record how each case fails today (in particular whether `Files.delete` deletes a read-only leftover or fails).
  - Note (2026-12-27): the interop suite uses them on Windows. Built with the Android Studio JBR (JDK 21) and Gradle (`:flightbox-host-tools:installDist`, `WA_FLIGHTBOX_NATIVE_LIBRARIES_DIR` holding the desktop libraries of `build_native_libraries.sh build --desktop`), run with `JAVA_HOME` set to Temurin JDK 25, the `bin` directory of the installation listed in `WA_FLIGHTBOX_C_BUILD_DIR`. With the Java skips removed, 13 cases failed: `ab:c` and `existing:c` gave `Error: cannot create ab:c.crypt.json.payload (existing file?)` for the cryptainer formats (`Paths.get` refuses the name) and `Error: cryptainer creation failed: an output sink failed [WA_STATUS_SINK_WRITE_FAILURE]` for the flightbox format; `C:clip` succeeded (exit 0, `C:clip.crypt.json` written into the current directory of drive `C:`); input `existing:c` gave `Error: cannot open the input file existing:c`; the read-only leftover was kept, `Files.delete` failing on it (`AccessDeniedException`), but the error line was the generic `Error: cryptainer creation failed: an output sink failed [WA_STATUS_SINK_WRITE_FAILURE]`. The drive in the directory part (`C:\...\sub\clip`) passed already.
- [x] 1.2 Add the unit tests of design D4 to `HostToolsTest.java` (path builders on Windows and POSIX, the read-only helper on Windows), and the `--chunk-size` cases (2^63, 2^63 + 5, 2^64 − 1, each identical to `--chunk-size 0`) to the driver tests, or to the driver parity tests of the interop suite for every port. Check that they fail today.
  - Note: the driver cases are in `InstalledHostToolsTest` (the installed driver, killed after 120 s), with Windows CLI tests of the read-only leftover and of `ab:c`, `ab:c.crypt` and the drive-relative basename in the three formats. The read-only helper test comes with 2.1, the helper not existing yet. Before the fixes: the colon test of `HostToolsTest` failed (`ab:c` gave `ab:c.crypt.json`), the CLI tests failed as in 1.1, and the driver test hung at 2^63 (killed after 120 s); 2^63 + 5 cannot fail on its outputs alone, 5-byte chunks giving the same cryptainer and payload ciphertext, and 2^64 - 1 threw.

## 2. Implementation

- [x] 2.1 D1: add `isReadOnlyRegularFile(Path)`, use it in `renameOver()` and before the deletion of a leftover temporary file in `FlightboxFileCliOutput`, refusing with `Error: cannot replace <flightbox file>~ (read-only file)`. Verified by 1.1 and 1.2 on Windows.
- [x] 2.2 D2: refuse a colon in the last component in `HostTools.buildCryptainerPath()` and `buildFlightboxFilePath()` on Windows. Verified by 1.1 and 1.2.
- [ ] 2.3 D3: compare the chunk size with `Long.compareUnsigned` in `FlightboxTestDriver.encryptChunks()`. Verified by 1.2.

## 3. Documentation

- [ ] 3.1 CLI specification: remove the §7 rows "Read-only leftover temporary file", "Colons in output basenames" and "Java `--chunk-size` from 2^63 to 2^64 − 1 (bug)", set the "As of" date, and remove these points and the `--chunk-size` sentence from §8, item 1. Verified by review.
- [ ] 3.2 CHANGELOG, Development section: the three Java fixes. Verified by review.
- [ ] 3.3 Mark JV-1 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md` (untracked, not committed), with the commits.

## 4. Verification

- [ ] 4.1 Run tox `java_flightbox` on Windows and in WSL. Verified by no failure.
- [ ] 4.2 Run the interop suite on Windows with the Java build (if 1.1 found it usable), with the C build for comparison. Verified by no failure, and by the Java cases running, not skipped. Record the counts, or why Java could not run.
- [ ] 4.3 Run `openspec validate fix-java-host-tools-windows-names-and-chunk-size --strict`. Verified by it passing.
