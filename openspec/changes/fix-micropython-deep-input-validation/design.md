## Context

See proposal.md for why. In `ports/reimplementations/micropython/src/cryptainer/`:

- `flightbox_utilities_implementation.py`, `ValidatingFlightBox.generate_cryptainer_base_and_secrets()`: runs
  `find_ill_formed_text()` on the cryptoconf, then on the metadata, then `validate_flightbox_inputs()`, then copies the
  metadata with `_copy_data_tree()`, then calls the core, which copies the cryptoconf with `_copy_data_tree()`.
- `text_validation.py`, `find_ill_formed_text()`: one recursive call per dict, list or tuple level, unbounded. It
  returns the location of the first ill-formed str, in depth-first order, keys of a dict before its values.
- `input_validation.py`: `_check_key_cipher_layers()` recurses once per nesting level and checks its level first, so
  its depth is bounded by `MAX_KEY_CIPHER_NESTING` (8); `_check_metadata_tree()` recurses once per level and checks
  its level first, so its depth is bounded by `MAX_METADATA_NESTING` (63), plus one. Every dict of the cryptoconf is
  checked by `_check_dict()` against its allowed keys, so a deep tree can't hide in the cryptoconf.
- `_flightbox.py`, `_copy_data_tree()`: recursive, unbounded, but only called on validated inputs.

## Goals / Non-Goals

**Goals:**
- No recursion error from the validating flightbox, whatever the input.
- A stack depth of the validation and of the copies that doesn't depend on the depth of the metadata.

**Non-Goals:**
- Measuring the real stack limit of each board (the port has no board CI); the change removes the dependency instead.
- The bare `FlightBox`, which integrators must not use (§10.1), and the recursion of the core over key cipher layers,
  bounded by the cap of 8 once validated.
- MicroPython's `json.dumps()`, written in C: 63 levels of C recursion are far below the C stack of boards.

## Decisions

### D1. Explicit stacks, same visiting order

`find_ill_formed_text()` keeps a stack of `(container, iterator, location prefix)` entries, and visits the trees in
the same order as today: for a dict, its keys first, then its values in order; for a list or tuple, its items in order.
The first ill-formed str found is therefore the same, with the same location string. `_check_metadata_tree()` and
`_copy_data_tree()` use the same pattern; the copy builds each container before pushing its children, so that the
result has the same shape and no aliasing.

Alternative: run `validate_flightbox_inputs()` before the text check, so that too-deep inputs are refused before the
recursive walk. Rejected: it changes which error is reported for inputs with both an ill-formed str and another fault,
and the metadata walks would still recurse 63 levels on boards.

### D2. A depth bound on the text walk

The text walk stops descending below `_MAX_TEXT_CHECK_DEPTH = 128` levels (a module constant of `text_validation.py`),
which is above every depth that the validation accepts: 63 levels of metadata, and the cryptoconf of 8 key cipher
nesting levels, each taking a few dict and list levels. Deeper parts are not checked for text; the depth checks that
follow refuse them with `NestingTooDeepError`. The bound also makes a cyclic tree end the walk, the metadata check then
refusing it as too deep. The bound is in levels of containers, so the walk takes O(size) time and O(128) stack entries.

Alternative: track the ids of visited containers to detect cycles. Rejected: it costs memory per container on boards,
and the depth bound already handles cycles.

### D3. Tests on both interpreters

The validation driver already rebuilds deep trees iteratively (`tests/_micropython_port_validation_driver.py`), so the
new cases (200 key cipher levels, 300 metadata dict levels, 2000 metadata list levels) run under CPython and under a
real MicroPython. Cyclic trees can't be sent through the driver's token format: that case is a CPython-only test of
the port.

## Risks / Trade-offs

- [An ill-formed str deeper than 128 levels is no longer reported as such] → Such inputs are refused anyway, with
  `NestingTooDeepError`, before any random draw.
- [The iterative walks are slower than the recursive ones under MicroPython] → They are linear like before; the
  metadata trees are small. The existing suites measure the overall time.

## Implementation notes

- **`_copy_data_tree()` is shared with wacryptolib.** The port's `_flightbox.py` is a verbatim copy of
  `src/wacryptolib/cryptainer/_flightbox.py` (`vendor_dependencies.py`, checked by
  `test_micropython_vendored_copies_are_verbatim`), so the iterative copy was written there and copied. Without
  recursion, a cyclic tree given to a bare `FlightBox` (or to wacryptolib's core with an unchecked cryptoconf) would
  have been copied until the memory ran out, where the recursive copy failed: the copy therefore keeps the depth of
  each container and raises beyond `_MAX_COPY_DEPTH = 1000` levels, with `RecursionError` under CPython (the class
  the recursive copy raised) and `RuntimeError` under MicroPython, which has no `RecursionError`. Validated inputs
  never come close. A wacryptolib test (`test_flightbox_core_copies_data_trees_without_recursion`) checks the
  copy, its absence of aliasing, a 999-level tree and the cyclic case.
- **Driver-side encoding.** `encode_data_tree()` of `tests/_micropython_port_interpreters.py`, which flattens the
  cases for the driver, was recursive: it is iterative now, for the 2000-level case.
- **Order of the depth-first walks.** The explicit stacks visit the same items in the same order as the recursions,
  so errors and locations are unchanged; in `_check_metadata_tree()`, the Extended JSON keyword check of a
  single-key dict still runs once its value has been checked.
- **`next()` with a default is avoided** (an optional builtin feature of MicroPython ports): the walks resume their
  iterators with `for ... else` loops instead.
- **Before the change**, of the three new driver cases only "2000 levels of metadata lists" fails under CPython
  (`RecursionError`); the other two are below CPython's recursion limit, and above the MicroPython limits measured by the proposal (not rerun on the old code under MicroPython). Shared sub-trees (a DAG)
  are still walked once per path, as before: an input reusing a sub-tree at every level of 63 levels takes
  exponential time, which this change does not address.

