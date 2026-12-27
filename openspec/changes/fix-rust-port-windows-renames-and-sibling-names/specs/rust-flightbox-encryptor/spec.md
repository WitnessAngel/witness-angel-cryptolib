## ADDED Requirements

### Requirement: Transient refusals of replacing renames of the host tools on Windows
On Windows, when a rename of the native file encryption tool that replaces a file fails because access is denied, the tool SHALL retry it for at least 2 seconds before it reports `Error: cannot replace <path>`. This covers the forced commit of each output, moving a payload file aside, putting it back, and the forced rename of a flightbox file. A read-only output SHALL still be refused before anything is moved.

#### Scenario: Previous outputs just written and read
- **WHEN** on Windows, the native tool writes outputs, another process reads them, and the tool is then run with `--force`, 100 times for each enabled format
- **THEN** every forced run exits with status 0 and replaces both outputs, leaving no `.tmp-NNN` or `.old-NNN` file

#### Scenario: Output held for a short time
- **WHEN** on Windows, the cryptainer file is held open by another process without sharing for deletion, and released 300 ms after the native tool is started with `--force`
- **THEN** the tool exits with status 0 and replaces both outputs

#### Scenario: Output held for the whole run
- **WHEN** on Windows, the payload file stays open in another process without sharing for deletion, and the native tool is run with `--force`
- **THEN** it exits with status 1 and `Error: cannot replace <payload file>`, and both previous outputs are unchanged

## MODIFIED Requirements

### Requirement: Search for free sibling names of the host tools
When the file encryption tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails because the name exists, whatever that name is (a symbolic link to nothing or a directory included, on every system), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are symbolic links to nothing, the payload file exists, and the native tool is run with `--force` on a POSIX system
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

#### Scenario: Directories at the first names
- **WHEN** `<output>.crypt.cbor.tmp-000`, `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are empty directories, the payload file exists, and the tool is run with `--format cbor --force`, natively on Windows and on POSIX systems, and under WASI
- **THEN** it exits with status 0, uses the names numbered `001`, and the three directories are unchanged and still empty

#### Scenario: Unwritable directory
- **WHEN** a user other than root runs the native tool on a POSIX system with `-o box/out`, `box` having the permissions `0500`
- **THEN** it exits with status 1 and `Error: cannot create box/out.crypt.cbor.payload (temporary file)` followed by the hint, and creates no file
