## ADDED Requirements

### Requirement: Flightbox suffix stripped from host tool basenames
Besides the `.crypt`, `.crypt.json` and `.crypt.cbor` suffixes of requirement "Host command-line tool", the host tool SHALL strip a trailing `.flightbox` suffix of the output basename, in any letter case, whatever the chosen format, before it appends the suffix of that format. It SHALL strip at most one typed suffix.

#### Scenario: Flightbox suffix stripped for another format
- **WHEN** the tool is run with the output basename `clip.FLIGHTBOX` and the WA-CBOR format, offloaded
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and no file whose name holds `.flightbox`

#### Scenario: Cryptainer suffix stripped for the flightbox format
- **WHEN** the tool is run with the output basename `clip.crypt.json` and `--format flightbox`
- **THEN** it writes `clip.flightbox`

## MODIFIED Requirements

### Requirement: Search for free sibling names of the host tool
When the host tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails because the name exists, whatever that name is (a symbolic link to nothing or a directory included, on every system), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are symbolic links to nothing, the payload file exists, and the tool is run with `--force`
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

#### Scenario: Directories at the first names
- **WHEN** `<output>.crypt.cbor.tmp-000`, `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are empty directories, the payload file exists, and the tool is run with `--format cbor --force`, on Windows as on POSIX systems
- **THEN** it exits with status 0, uses the names numbered `001`, and the three directories are unchanged and still empty

#### Scenario: Unwritable directory
- **WHEN** a user other than root runs the tool on a POSIX system with `-o box/out`, `box` having the permissions `0500`
- **THEN** it exits with status 1 and `Error: cannot create box/out.crypt.cbor.payload (temporary file)` followed by the hint, and creates no file
