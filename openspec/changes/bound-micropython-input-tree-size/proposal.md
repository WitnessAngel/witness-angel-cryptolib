## Why

Review finding MPY-21 (P3), found on 2026-12-27 while implementing `fix-micropython-deep-input-validation` (`a0b31cd`): the `ValidatingFlightBox` of the MicroPython port walks the cryptoconf and the metadata as trees, so a container referenced several times (a DAG) is walked once per path. The walks are the text check `find_ill_formed_text()`, the metadata check `_check_metadata_tree()`, the copies `_copy_data_tree()`, and then `json.dumps()` and the core.

Metadata that reuses one dict twice at each of its 63 accepted levels has 2^63 paths, so the validation never ends. A cryptoconf whose shared secrets reuse one shard list at each of the 8 key cipher levels, with 30 shards, has 30^8 paths of key cipher layers. The call hangs before any random draw. Python objects make such inputs cost nothing to build, which the encoded inputs of the C, Rust and Go encryptors cannot do. Go also bounds its native metadata to `MaxMetadataNodeCount` (2^20 nodes, counted as an expanded tree).

## What Changes

- Before any other check, the validating flightbox counts the nodes of the cryptoconf and of the metadata as expanded trees: dicts, lists, tuples and values, a shared container counted each time it appears. It stops counting as soon as a bound is passed, so the count takes O(bound) time whatever the input.
- The bounds are 4096 nodes for the cryptoconf (`MAX_CRYPTOCONF_NODE_COUNT`) and 65,536 for the metadata (`MAX_METADATA_NODE_COUNT`). An input beyond its bound is refused with `InvalidInputError`, before any random draw.
- Like the text check, the count descends at most `_MAX_TEXT_CHECK_DEPTH` (128) levels. A cyclic or too-deep input is therefore still refused by the depth checks with `NestingTooDeepError`, unless its expanded size passes the bound first.
- Encryptor specification §10.1 lists both bounds with the other policy choices of the port.
- Tests: a metadata DAG of 63 levels, a cryptoconf DAG of shared shard lists, inputs just under and over each bound, under CPython and MicroPython.

**BREAKING** for the port only: cryptoconfs of more than 4096 nodes and metadata of more than 65,536 nodes were accepted when they were plain trees. Boards cannot hold such trees, and every cryptoconf of the shared samples and tests stays far below the bounds (checked by a task).

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `micropython-flightbox-encryptor` (created by `fix-micropython-deep-input-validation`): a requirement on the expanded size of the inputs.

## Impact

- Code: `ports/reimplementations/micropython/src/cryptainer/text_validation.py` (a bounded node count next to `find_ill_formed_text()`), `input_validation.py` (the two constants), `flightbox_utilities_implementation.py` (`ValidatingFlightBox.generate_cryptainer_base_and_secrets()`).
- Tests: `tests/test_micropython_port.py` (rejection cases, with their MicroPython variants through `tests/_micropython_port_validation_driver.py`, which must express shared sub-trees), and `tests/test_micropython_port_text_validation.py`.
- Docs: `docs/flightbox_specifications/flightbox_encryptor_specification.md` §10.1, CHANGELOG.
- Order: after `fix-micropython-deep-input-validation`, implemented (`a0b31cd`), whose iterative walks it reuses.
