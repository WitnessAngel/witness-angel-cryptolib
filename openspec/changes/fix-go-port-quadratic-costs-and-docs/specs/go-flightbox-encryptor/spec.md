## ADDED Requirements

### Requirement: Cost of writing metadata and loading profiles
The Go port SHALL write the canonical WA-CBOR form of a map of n entries in O(n log n) time, whatever the number of distinct key lengths, and SHALL detect duplicate key entries of a device profile of n entries in O(n) expected time. The bytes written, the errors and their locations SHALL be unchanged.

#### Scenario: Metadata with many distinct key lengths
- **WHEN** an inline cryptainer is written in WA-CBOR with metadata of N keys of one length plus several thousand keys of distinct lengths
- **THEN** it takes at most twice the time of metadata with the same number of keys, all of one length, and its bytes are those of the previous writer

#### Scenario: Profile with many key entries
- **WHEN** device profiles of 12,500, 25,000 and 50,000 distinct X25519 key entries are loaded
- **THEN** each doubling of the entry count at most triples the load time

#### Scenario: Duplicate key entry
- **WHEN** a device profile holds a key entry equal to an earlier one by algorithm, keychain uid and trustee identity
- **THEN** the load fails with the same status and location as before
