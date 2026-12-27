## Context

See proposal.md for the finding. In `ports/reimplementations/micropython/src/cryptainer/`, after `a0b31cd`:

- `ValidatingFlightBox.generate_cryptainer_base_and_secrets()` (`flightbox_utilities_implementation.py`) runs `find_ill_formed_text()` on the cryptoconf, then on the metadata, then `validate_flightbox_inputs()`, then copies the metadata, then calls the core, which copies the cryptoconf.
- `find_ill_formed_text()` (`text_validation.py`) walks with an explicit stack of iterators, descending at most `_MAX_TEXT_CHECK_DEPTH` (128) levels, so a cycle ends the walk at that depth. It does not remember visited containers, so a DAG is walked once per path.
- `validate_flightbox_inputs()` (`input_validation.py`) checks every dict of the cryptoconf against its allowed keys, the key cipher nesting (at most `MAX_KEY_CIPHER_NESTING`, 8), the shard counts (at most 30), and the metadata depth (at most `MAX_METADATA_NESTING`, 63).

## Goals / Non-Goals

**Goals:**
- Every call of the validating flightbox ends in time bounded by its bounds, whatever the sharing of its inputs.
- Results unchanged for every input below the bounds.

**Non-Goals:**
- Detecting shared containers, to walk each once: the copies and `json.dumps()` expand them anyway, and the cryptainer holds the expanded tree.
- The bare `FlightBox`, which integrators must not use (§10.1).
- The time of the encryption itself: a cryptoconf of 4096 nodes can still ask for many RSA encryptions, as it can in the other ports.

## Decisions

### D1. Count the expanded tree, with a bound, before anything else

A function `count_data_tree_nodes(tree, max_count)` in `text_validation.py` walks like `find_ill_formed_text()`, with an explicit stack, the same order and the same depth limit of `_MAX_TEXT_CHECK_DEPTH` levels. It counts one node per container and per value, and returns as soon as the count passes `max_count`, with `max_count + 1`. Its cost is O(max_count) steps and O(128) stack entries.

`generate_cryptainer_base_and_secrets()` calls it first, on the cryptoconf with `MAX_CRYPTOCONF_NODE_COUNT`, then on the metadata with `MAX_METADATA_NODE_COUNT`. An input over its bound raises `InvalidInputError`, through `raise_validation_error()` like the text check: "Cryptoconf has more than 4096 nodes (dicts, lists and values, a shared one counted each time it appears)", and the same for "Cryptainer metadata" with 65536. The later walks then visit at most that many nodes each.

Alternatives:
- Count inside `find_ill_formed_text()`, to walk once. Rejected: that function returns a location, and mixing a second result into it makes its contract and tests harder. Two walks of at most 65,536 nodes are cheap next to the encryption.
- Remember visited containers by `id()`. Rejected: memory per container on boards, and the expanded tree is what gets copied and written anyway.

### D2. The bounds

- `MAX_METADATA_NODE_COUNT = 65536` (2^16). Go uses 2^20 for host machines; on boards, 65,536 Python objects already take more than a megabyte, so no plain tree that a board can hold is refused.
- `MAX_CRYPTOCONF_NODE_COUNT = 4096` (2^12). A cryptoconf of 30 shards of 3 key cipher layers each has a few hundred nodes. The largest cryptoconf of the shared samples and tests is counted by a task, which records the margin.

Both are module constants of `input_validation.py`, next to `MAX_KEY_CIPHER_NESTING` and `MAX_METADATA_NESTING`, and are exported with them.

### D3. Cycles and deep inputs keep their errors

The count descends at most 128 levels, like the text check. A cycle of one container is thus counted 128 times, far below the bounds, and is still refused by the depth checks with `NestingTooDeepError`, as specified by `fix-micropython-deep-input-validation`. So is any single-path deep input. A cyclic or deep input that branches, whose expansion down to 128 levels passes a bound, gets `InvalidInputError` instead. Such inputs made the calls hang before this change, so no previous result changes.

### D4. Tests

- The validation driver (`tests/_micropython_port_validation_driver.py`) builds its trees from a token format. It gains a way to reference an earlier container, so that a DAG can be sent to a real MicroPython.
- New cases of `test_micropython_flightbox_rejections_are_the_same_under_each_interpreter`:
  - a metadata DAG of 63 levels, each dict holding the next one under 2 keys;
  - a cryptoconf whose 8 levels of shared secrets reuse one shard list of 30 shards;
  - metadata of exactly 65,536 nodes (accepted) and of 65,537 (refused);
  - a cryptoconf at 4096 nodes and at 4097. A cryptoconf that large is only valid with a cryptoconf of many symmetric key cipher layers; the case expects `InvalidInputError` over the bound, and below it the result of today.
- Each case asserts the error class, no random draw, and a time limit (pytest timeout) for the DAGs.

## Risks / Trade-offs

- [A host integrator of the unix port with a metadata tree over 65,536 nodes gets an error] → It is listed in §10.1 and the CHANGELOG; such metadata belongs in the payload.
- [The count adds a walk to every encryption] → At most 4096 + 65,536 steps, and usually a few dozen.
