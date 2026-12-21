## ADDED Requirements

### Requirement: Java flightbox file encryptor
`createFlightboxFile` SHALL take a committing output, with a write method and a commit method. It SHALL write the label and head bytes and commit them before it returns, write the bytes of each chunk call, and write then commit the remaining bytes at finalization. Ready-made outputs SHALL commit a `FileChannel` with `force(true)`.

#### Scenario: Recording into a file channel
- **WHEN** a Java program streams a payload into a `FileChannel` through `createFlightboxFile` and its ready-made output
- **THEN** the channel is forced once after the head and once after the tail, and wacryptolib loads the file with no finding

#### Scenario: Failing commit
- **WHEN** the commit method throws an `IOException` at creation
- **THEN** `createFlightboxFile` throws the sink write failure error, with the `IOException` as its cause, and no encryptor is returned

### Requirement: Java flightbox files
The Java file helper SHALL write the flightbox layout by the rules of `flightbox-file-format`, including on Android, where the temporary file and the final file are in the same app-specific directory.

#### Scenario: Helper on Android
- **WHEN** the Android test app encrypts a payload into its files directory in the flightbox layout
- **THEN** the directory holds `<basename>.flightbox` and no `<basename>.flightbox~`, and the file decrypts with wacryptolib once copied out

### Requirement: Java host tools write flightbox files
The Java `wa_flightbox_encrypt_file_cli` SHALL accept `--format flightbox`, and its test driver the `--output-flightbox` option of `encrypt-cryptainer`, also in batch mode.

#### Scenario: Java build in the flightbox interop tests
- **WHEN** the interoperability suite runs its flightbox tests against the Java build
- **THEN** the Java files are identical to those of the C build for the same arguments

### Requirement: Golden flightbox cases in Java
The Java tests SHALL replay the flightbox golden parity cases byte for byte, under the test-support native library.

#### Scenario: Golden flightbox replay
- **WHEN** the Java test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes
