## 1. Tests first

- [ ] 1.1 Add the unit test of design D3 for the sibling names to `ports/reimplementations/c-language/tests/unit/test_wa_encrypt_file_cli_commit.c` (or `test_wa_encrypt_file_cli_existing_outputs.c`). Empty directories at `<cryptainer file>.tmp-000`, `<payload file>.tmp-000` and `<payload file>.old-000`, an existing payload file, a run with `--format cbor --force`: exit 0, outputs at their final paths, the three directories unchanged and empty, no `.tmp-001` or `.old-001` left. Build with the MSYS2 UCRT64 helper (`build_c_flightbox_msys2.sh`) and check that the test fails on Windows today with `Error: cannot create ... (temporary file)`, and passes in WSL.
- [ ] 1.2 Add to `test_wa_tool_nfc_names.c`, or to the existing output-name tests, the case `wa_tool_build_cryptainer_path("clip.FLIGHTBOX", WA_DOCUMENT_FORMAT_CBOR)` giving `clip.crypt.cbor` (and `clip.crypt.json` for JSON). Add to `test_flightbox_file_interop.py`, or to `test_c_flightbox_cli_files.py`, a run with `-o clip.flightbox --format cbor` that writes `clip.crypt.cbor` and `clip.crypt.cbor.payload` only. Verified by both passing today (they pin existing behaviour).
- [ ] 1.3 Add the interop case of design D3 to `ports/reimplementations/c-language/tests/interop/test_c_flightbox_cli_files.py`: directories at the first `.tmp-NNN` and `.old-NNN` names, for every build. On Windows, skip the Rust and Go builds with a reason naming this change and the report finding C-PAR-1. Verified by it failing for the C builds on Windows before task 2.1.

## 2. Implementation

- [ ] 2.1 D1: in the Windows branch of `wa_tool_open_output_file_with_permissions()` (`ports/reimplementations/c-language/tools/wa_tool_common.c`), after `CreateFileW(CREATE_NEW)` fails with `ERROR_ACCESS_DENIED`, set `errno` to `EEXIST` when `GetFileAttributesW()` on the path succeeds, else keep `EACCES`. Update the comment of `wa_tool_open_new_sibling_file()` to name the directory case. Verified by 1.1 and 1.3 passing on Windows (MSYS2 build) and in WSL.

## 3. Documentation

- [ ] 3.1 CHANGELOG, Development section: on Windows, the C host tool skips a `.tmp-NNN` or `.old-NNN` name taken by a directory, as on POSIX systems (CLI specification §3.6, step 1). Verified by review.
- [ ] 3.2 `ports/reimplementations/c-language/README.md`: no change expected. Check that the paragraph on output names (typed suffixes, including `.flightbox`) still matches. Verified by review.
- [ ] 3.3 Mark C-PAR-1 and C-PAR-2 as fixed in `___REVIEW_PARITY_C.md` (untracked, not committed), with the commits. Add to the Rust and Go review notes, or to `___CODE_REVIEW_REMAINING_FINDINGS.md`, that their tools probably share C-PAR-1 on Windows.

## 4. Verification

- [ ] 4.1 Run `ctest` for both backends with the MSYS2 UCRT64 build on Windows, and `build_and_test_all_backends.sh` (tox `c_flightbox`) in WSL. Verified by no failure.
- [ ] 4.2 Run the interop suite on Windows with `WA_FLIGHTBOX_C_BUILD_DIR` set to the Mbed TLS and wolfCrypt builds. Verified by no failure, and by the new case running for C. Record the counts. Before this change: 1594 passed, 56 skipped.
- [ ] 4.3 Run `openspec validate fix-c-port-windows-sibling-names-and-suffix-spec --strict`. Verified by it passing.
