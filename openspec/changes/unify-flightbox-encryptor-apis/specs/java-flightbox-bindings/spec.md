## MODIFIED Requirements

### Requirement: Java finishing and finished cryptainers
The Java wrapper SHALL provide an operation named `finalizeCryptainer`, neither `finalize` nor `finish`, which ends step 2 and runs step 3, writes the remaining payload ciphertext to the payload stream, and returns a finished cryptainer. A finished cryptainer SHALL give its document as a new byte array or written to an `OutputStream`, and SHALL give its document format and file suffix.

#### Scenario: Finishing an offloaded encryptor
- **WHEN** a Java program feeds a payload to an offloaded encryptor and calls `finalizeCryptainer`
- **THEN** the remaining payload ciphertext is written to the payload stream, and the finished cryptainer gives its document as a byte array and written to an `OutputStream`, with the same bytes, and gives its document format and file suffix
