# micropython-flightbox-encryptor Specification

## Purpose

Behaviour of the MicroPython flightbox port (`ports/reimplementations/micropython/`) that its integrators rely on: the
upfront validation of its inputs, its errors, and its stack usage on boards.

## Requirements

### Requirement: Too deep inputs refused with a nesting error
The validating flightbox of the MicroPython port SHALL refuse a cryptoconf whose key cipher layers nest beyond its
limit, and metadata whose dicts and lists nest beyond its limit, with `NestingTooDeepError`, whatever their depth,
before any random draw, under CPython and under MicroPython. It SHALL NOT raise a recursion error for such inputs.

#### Scenario: Key cipher layers far beyond the limit
- **WHEN** a cryptoconf nests 200 levels of symmetric key cipher layers
- **THEN** the validating flightbox raises `NestingTooDeepError`, and draws no random bytes

#### Scenario: Metadata far beyond the limit
- **WHEN** the metadata nests 300 levels of dicts, or 2000 levels of lists
- **THEN** the validating flightbox raises `NestingTooDeepError`, and draws no random bytes

#### Scenario: Cyclic metadata
- **WHEN** the metadata is a dict which holds itself
- **THEN** the validating flightbox raises a `FlightboxError` subclass, in bounded time and memory, and draws no
  random bytes

### Requirement: Validation stack independent of the metadata depth
The validation and the copy of the inputs SHALL use a stack depth which does not grow with the nesting depth of the
metadata, so that metadata at the accepted maximum depth is accepted on boards with small stacks. The depth of their
recursion over key cipher layers SHALL stay bounded by the key cipher nesting limit.

#### Scenario: Metadata at the maximum depth
- **WHEN** the metadata nests exactly the maximum accepted number of levels, and the cryptoconf is otherwise valid
- **THEN** the validating flightbox accepts it and goes on to its first random draw

### Requirement: Unchanged results for other inputs
For every input that the validating flightbox refused with a `FlightboxError` before this requirement, it SHALL raise
the same error class, with the same message and location; every input it accepted SHALL still be accepted.

#### Scenario: Ill-formed text in nested metadata
- **WHEN** the metadata holds a lone surrogate at `["a"][2]`, within the nesting limit
- **THEN** the error and its location are the same as before, `["a"][2]`

### Requirement: Expanded size of the inputs bounded
The validating flightbox SHALL count the nodes of the cryptoconf and of the metadata as expanded trees, a shared container counted each time it appears, and SHALL refuse more than 4096 cryptoconf nodes or 65,536 metadata nodes with `InvalidInputError`, before any other check and any random draw, in time bounded by these numbers, under CPython and MicroPython.

#### Scenario: Metadata sharing its sub-trees
- **WHEN** the metadata nests 63 levels of dicts, each holding the next one under two keys
- **THEN** the validating flightbox raises `InvalidInputError` within a few seconds, and draws no random bytes

#### Scenario: Cryptoconf sharing its shard lists
- **WHEN** a cryptoconf nests 8 levels of shared secrets, each level reusing one list of 30 shards
- **THEN** the validating flightbox raises `InvalidInputError` within a few seconds, and draws no random bytes

#### Scenario: Metadata at the bound
- **WHEN** otherwise valid metadata has exactly 65,536 nodes
- **THEN** it is accepted, and with one more node it is refused with `InvalidInputError`

#### Scenario: Cyclic metadata keeps its error
- **WHEN** the metadata is a dict which holds itself
- **THEN** the validating flightbox raises `NestingTooDeepError`, as before
