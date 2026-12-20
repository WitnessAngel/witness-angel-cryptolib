## ADDED Requirements

### Requirement: Metadata decoding check of test builds
The C-compatible interface of a test build SHALL offer an operation that decodes WA-CBOR metadata with the limits of a loaded profile, as the creation of an encryptor does, and returns the status, without creating anything. The operation SHALL be absent from release libraries.

#### Scenario: Decoding told from creation
- **WHEN** metadata nested over 64 levels, then over 65 levels, is checked and then given to the creation of an encryptor
- **THEN** the check accepts the first and refuses the second as nested too deeply, and the creation refuses both

#### Scenario: Release library
- **WHEN** the release check is run on a library holding the operation
- **THEN** the check fails
