## 1. Tests first

- [x] 1.1 In `tests/test_micropython_port.py`, add to `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter` the cases "200 levels of symmetric key cipher layers", "300 levels of metadata dicts" and "2000 levels of metadata lists", each expecting `NestingTooDeepError` with an unchanged cryptoconf and no random draw; check that they fail today under CPython with a `RecursionError` (run the CPython variant)
  Done 2026-12-27: under CPython, before group 2, only "2000 levels of metadata lists" fails (`RecursionError`, `flightbox_error` false); the 200-level and 300-level cases are below CPython's recursion limit. The driver-side `encode_data_tree()` of `tests/_micropython_port_interpreters.py` had to become iterative for the 2000-level case.
- [x] 1.2 Add a CPython-only test: a metadata dict holding itself is refused with a `FlightboxError` subclass, without random draw, within a few seconds (pytest timeout)
  Done: `test_micropython_flightbox_refuses_cyclic_metadata_before_any_random_draw`, a dict holding itself and a list holding itself, `NestingTooDeepError`, `pytest.mark.timeout(10)`; it failed before group 2 (`RecursionError`).
- [x] 1.3 Add a test that the locations of ill-formed text are unchanged: the existing `find_ill_formed_text` cases of `tests/test_micropython_port_text_validation.py` (`_data_tree_cases`) must pass unchanged after group 2, plus one case at 100 levels of nesting giving the full location string
  Done: 50 dicts alternating with 50 lists, location `['k'][1]` repeated 50 times.

## 2. Iterative walks

- [x] 2.1 Rewrite `find_ill_formed_text()` in `text_validation.py` with an explicit stack and the depth bound `_MAX_TEXT_CHECK_DEPTH = 128` (design D1, D2); verify with group 1 tests and the existing text validation tests
- [x] 2.2 Rewrite `_check_metadata_tree()` in `input_validation.py` with an explicit stack, same checks and messages, same order of errors; verify with the existing rejection tests
- [x] 2.3 Rewrite `_copy_data_tree()` in `_flightbox.py` with an explicit stack, keeping the no-aliasing guarantee and tuples copied as lists; verify with the existing aliasing tests of the port
  Done in `src/wacryptolib/cryptainer/_flightbox.py`, of which the port's `_flightbox.py` is a verbatim copy, with a depth bound for cyclic trees (see the implementation notes of the design), and a wacryptolib test.
- [x] 2.4 Check that the new code only uses what MicroPython 1.22 supports: the packaging and syntax tests of `tests/test_micropython_port_packaging.py` pass, and so do the MicroPython variants of group 4
  Done: no f-string, no `next()` default; packaging tests pass, and the MicroPython variants of group 4.

## 3. Documentation

- [x] 3.1 Encryptor specification §10.1 (`docs/flightbox_specifications/flightbox_encryptor_specification.md`): state that inputs nested beyond the limits are refused with `NestingTooDeepError` whatever their depth, and that the validation's stack doesn't grow with the metadata depth
- [x] 3.2 CHANGELOG, Development section: the fix of MPY-20
- [x] 3.3 Mark MPY-20 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md` (untracked, not committed)
  Done (untracked file).

## 4. Verification

- [x] 4.1 Run `tox -e micropython_flightbox` on Windows (MicroPython variants skipped) and in WSL with `WA_MICROPYTHON` set to the 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`: all new cases pass under both interpreters, the only failure allowed being the known local CRLF one of `test_micropython_vendored_copies_are_verbatim`
  Done 2026-12-27: Windows, `tox -e micropython_flightbox` 138 passed, 3 skipped (MicroPython variants), 1 failed (the known `test_micropython_vendored_copies_are_verbatim`, stale `lib/hpke_x25519_seal.py` from CRLF); WSL Ubuntu-24.04 with the 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`: 141 passed, the same known failure only.
- [x] 4.2 Under the MicroPython unix port, compare `micropython.stack_use()` measured inside the validation (e.g. from a monkeypatched `_check_uuid` or a metadata leaf check) for metadata of 1 and of 63 levels: the difference must be a few hundred bytes at most, not proportional to the depth; record the numbers in the commit message
  Done under the 1.22.2 unix port (`micropython.stack_use()` sampled at each call of the metadata check and of `is_well_formed_text`, metadata whose deepest leaf is a str): after the change, 2320 bytes (metadata check) and 2368 bytes (text check) for both 1 and 63 levels; before, 3120 and 2240 bytes for 1 level, 74544 and 24064 bytes for 63 levels (the metadata figure includes the frames of the sampling wrapper, called recursively).
