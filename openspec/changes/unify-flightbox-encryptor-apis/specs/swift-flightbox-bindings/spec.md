## MODIFIED Requirements

### Requirement: Swift chunk encryption and finishing
The Swift layer SHALL encrypt chunks from any contiguous bytes (`Data`, `[UInt8]`, `UnsafeRawBufferPointer`), read in place. It SHALL provide an operation named `finalizeCryptainer`, as in the Java wrapper, which ends step 2 and runs step 3, delivers the remaining payload ciphertext, and returns a finished cryptainer.

#### Scenario: Slices of Data
- **WHEN** chunks are given as `Data` slices whose start index is not zero
- **THEN** exactly the bytes of each slice are encrypted, and the output equals that of the same bytes given as fresh `Data` values
