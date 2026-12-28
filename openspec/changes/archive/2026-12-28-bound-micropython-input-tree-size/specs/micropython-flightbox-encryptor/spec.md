## ADDED Requirements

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
