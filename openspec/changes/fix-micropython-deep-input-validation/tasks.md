## 1. Tests first

- [ ] 1.1 In `tests/test_micropython_port.py`, add to `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter` the cases "200 levels of symmetric key cipher layers", "300 levels of metadata dicts" and "2000 levels of metadata lists", each expecting `NestingTooDeepError` with an unchanged cryptoconf and no random draw; check that they fail today under CPython with a `RecursionError` (run the CPython variant)
- [ ] 1.2 Add a CPython-only test: a metadata dict holding itself is refused with a `FlightboxError` subclass, without random draw, within a few seconds (pytest timeout)
- [ ] 1.3 Add a test that the locations of ill-formed text are unchanged: the existing `find_ill_formed_text` cases of `tests/test_micropython_port_text_validation.py` (`_data_tree_cases`) must pass unchanged after group 2, plus one case at 100 levels of nesting giving the full location string

## 2. Iterative walks

- [ ] 2.1 Rewrite `find_ill_formed_text()` in `text_validation.py` with an explicit stack and the depth bound `_MAX_TEXT_CHECK_DEPTH = 128` (design D1, D2); verify with group 1 tests and the existing text validation tests
- [ ] 2.2 Rewrite `_check_metadata_tree()` in `input_validation.py` with an explicit stack, same checks and messages, same order of errors; verify with the existing rejection tests
- [ ] 2.3 Rewrite `_copy_data_tree()` in `_flightbox.py` with an explicit stack, keeping the no-aliasing guarantee and tuples copied as lists; verify with the existing aliasing tests of the port
- [ ] 2.4 Check that the new code only uses what MicroPython 1.22 supports: the packaging and syntax tests of `tests/test_micropython_port_packaging.py` pass, and so do the MicroPython variants of group 4

## 3. Documentation

- [ ] 3.1 Encryptor specification §10.1 (`docs/flightbox_specifications/flightbox_encryptor_specification.md`): state that inputs nested beyond the limits are refused with `NestingTooDeepError` whatever their depth, and that the validation's stack doesn't grow with the metadata depth
- [ ] 3.2 CHANGELOG, Development section: the fix of MPY-20
- [ ] 3.3 Mark MPY-20 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md` (untracked, not committed)

## 4. Verification

- [ ] 4.1 Run `tox -e micropython_flightbox` on Windows (MicroPython variants skipped) and in WSL with `WA_MICROPYTHON` set to the 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`: all new cases pass under both interpreters, the only failure allowed being the known local CRLF one of `test_micropython_vendored_copies_are_verbatim`
- [ ] 4.2 Under the MicroPython unix port, compare `micropython.stack_use()` measured inside the validation (e.g. from a monkeypatched `_check_uuid` or a metadata leaf check) for metadata of 1 and of 63 levels: the difference must be a few hundred bytes at most, not proportional to the depth; record the numbers in the commit message
