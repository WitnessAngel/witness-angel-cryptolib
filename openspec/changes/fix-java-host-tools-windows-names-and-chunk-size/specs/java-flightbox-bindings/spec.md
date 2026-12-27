## ADDED Requirements

### Requirement: Java encrypt-file tool output names on Windows
On Windows, the Java `wa_flightbox_encrypt_file_cli` SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file.

#### Scenario: Colon in the file name
- **WHEN** the Java tool is run on Windows with `-o ab:c`, or with `-o C:clip`
- **THEN** it exits with status 1 and `Error: invalid output basename`, and creates no file

### Requirement: Java read-only leftover temporary flightbox file
On Windows, with `--force --format flightbox`, the Java `wa_flightbox_encrypt_file_cli` SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the Java tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged

### Requirement: Java test driver chunk size
The Java test driver SHALL compare its `--chunk-size` with the payload length as an unsigned 64-bit value, any non-zero value at least the payload length giving a single chunk.

#### Scenario: Chunk sizes of 2^63 and more
- **WHEN** `encrypt-cryptainer` is run with `--chunk-size` 9223372036854775808, 9223372036854775813 or 18446744073709551615
- **THEN** each run exits with status 0, and its cryptainer is identical to that of the same run with `--chunk-size 0`
