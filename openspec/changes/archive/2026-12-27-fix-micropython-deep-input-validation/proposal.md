## Why

Review finding MPY-20, found on 2026-12-24 by the MicroPython runs of the rejection suites (`f2b2f95`):
`ValidatingFlightBox` of the MicroPython port raises a bare `RuntimeError: maximum recursion depth exceeded` (CPython:
`RecursionError`), not `NestingTooDeepError`, for inputs nested deeply enough. Its text check
`find_ill_formed_text()` (`ports/reimplementations/micropython/src/cryptainer/text_validation.py`) recurses over the
whole cryptoconf and metadata, without a limit, before the bounded depth checks of `validate_flightbox_inputs()` run.

On the MicroPython unix port it fails from about 110 levels of key cipher layers, and between 200 and 250 levels of
nested metadata dicts; CPython from about 500 and 600 to 1100. The error is still raised before any random draw, but
it is not a `FlightboxError`, which integrators catch. Boards have much smaller stacks than the unix port (the main
task of an ESP32 port has 16 KB of C stack), so their limit may fall below what the port accepts: 63 levels of
metadata, walked recursively by the text check, by `_check_metadata_tree()` and by `_copy_data_tree()`. Valid inputs
would then fail, which nothing has measured yet.

## What Changes

- The text check walks the data trees with an explicit stack, not with recursion. It stops descending below a fixed
  depth, above every depth that the validation accepts, so that deeper parts and cyclic trees are left to the depth
  checks, which refuse them with `NestingTooDeepError` or `InvalidInputError`.
- The metadata depth check (`_check_metadata_tree()`) and the copy of the metadata and of the cryptoconf
  (`_copy_data_tree()`) walk with an explicit stack too, so that the stack used by the validation no longer grows with
  the depth of the metadata.
- Errors, messages and locations are unchanged for every input that is refused today with a `FlightboxError`.
- Tests: driver cases just above the limits (200 levels of key cipher layers, 300 and 2000 levels of metadata dicts
  and lists) expect `NestingTooDeepError` under CPython and under a real MicroPython; a cyclic metadata dict is
  refused under CPython.
- Encryptor specification §10.1: inputs nested beyond the limits are refused with `NestingTooDeepError` whatever
  their depth.

Not breaking: the inputs which failed with a recursion error now fail with `NestingTooDeepError`, a `RuntimeError`
too; all other results are unchanged.

## Capabilities

### New Capabilities

- `micropython-flightbox-encryptor`: the behaviour of the MicroPython flightbox port that its integrators rely on,
  starting with the upfront validation of its inputs and its stack usage.

### Modified Capabilities

(none)

## Impact

- Code: `ports/reimplementations/micropython/src/cryptainer/text_validation.py` (`find_ill_formed_text()`),
  `input_validation.py` (`_check_metadata_tree()`), `_flightbox.py` (`_copy_data_tree()`).
- Tests: `tests/test_micropython_port.py` and `tests/test_micropython_port_text_validation.py`, with their
  MicroPython-interpreter variants (`tests/_micropython_port_validation_driver.py`).
- Docs: `docs/flightbox_specifications/flightbox_encryptor_specification.md` §10.1, CHANGELOG.
- Coordination: `bound-rsa-exponent-and-warn-on-weak-profiles` changes `flightbox_utilities_implementation.py` and
  `tests/test_micropython_port.py` of the same port, at other places (RSA key checks); either order works.
