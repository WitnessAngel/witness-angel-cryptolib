## 1. Tests first

- [x] 1.1 Give the validation driver (`tests/_micropython_port_validation_driver.py`) a token that references an earlier container, so that a DAG can be rebuilt under MicroPython; test it with a small DAG round trip under both interpreters.
- [x] 1.2 Add the cases of design D4 to `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter` in `tests/test_micropython_port.py`: the metadata DAG, the cryptoconf DAG, the metadata at 65,536 and 65,537 nodes, and the cryptoconf at 4096 and 4097 nodes. Each asserts the error class (or acceptance), no random draw, and a pytest timeout for the DAGs. Check under CPython that the DAG cases hang today (stopped by the timeout).
- [x] 1.3 Keep the cyclic metadata test of `fix-micropython-deep-input-validation`, which must still give `NestingTooDeepError`.

## 2. Implementation

- [x] 2.1 Add `count_data_tree_nodes(tree, max_count)` to `text_validation.py` (design D1), with the same walk order and depth limit as `find_ill_formed_text()`, and unit tests in `tests/test_micropython_port_text_validation.py`: a scalar (1), a flat list, a DAG (shared container counted per path), a cycle (counted down to 128 levels), and the early return at `max_count + 1`.
- [x] 2.2 Add `MAX_CRYPTOCONF_NODE_COUNT = 4096` and `MAX_METADATA_NODE_COUNT = 65536` to `input_validation.py` (design D2), and call the count first in `ValidatingFlightBox.generate_cryptainer_base_and_secrets()`, raising `InvalidInputError` through `raise_validation_error()` with the messages of D1. Verified by group 1.
- [x] 2.3 Count the nodes of every cryptoconf of the shared samples and of the port's tests, and record the largest in the commit message, to confirm the margin under 4096.
- [x] 2.4 Check that the new code only uses what MicroPython 1.22 supports: the packaging and syntax tests of `tests/test_micropython_port_packaging.py` pass.
  Note: they pass on Windows (CPython), and the smoke run and the validation driver import and run the new code under the
  MicroPython 1.22.2 unix port in WSL; there, `test_micropython_vendoring_patches_are_applied` fails because WSL's git
  can't read a worktree whose `.git` file holds a Windows path (`P:/...`), foreign to this change.

## 3. Documentation

- [x] 3.1 Encryptor specification §10.1: add both bounds to the list of policy choices of the port, with the error, and the reason (Python inputs can share sub-trees, which the copies and the cryptainer expand).
- [x] 3.2 CHANGELOG, Development section: the bounds (BREAKING for the MicroPython port).
- [x] 3.3 Mark MPY-21 as fixed in `___CODE_REVIEW_REMAINING_FINDINGS.md` (untracked, not committed).

## 4. Verification

- [x] 4.1 Run `tox -e micropython_flightbox` on Windows, and in WSL with `WA_MICROPYTHON` set to the 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`. Verified by the new cases passing under both interpreters, the only failure allowed being the known local CRLF one of `test_micropython_vendored_copies_are_verbatim`.
  Note (2026-12-27): on Windows, 142 passed and 4 skipped (the MicroPython variants, no MicroPython on Windows); in WSL
  with the MicroPython 1.22.2 unix port and `WA_REQUIRE_MICROPYTHON=1`, 145 passed and 1 failed: `test_micropython_vendoring_patches_are_applied`,
  whose `git apply` fails since WSL's git can't read a worktree whose `.git` file holds a Windows path, foreign to this change.
  The CRLF failure of `test_micropython_vendored_copies_are_verbatim` did not occur in this worktree.
- [x] 4.2 Run `openspec validate bound-micropython-input-tree-size --strict`. Verified by it passing.
