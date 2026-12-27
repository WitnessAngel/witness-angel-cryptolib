## ADDED Requirements

### Requirement: Flightbox suffix stripped from tool basenames
Besides the `.crypt`, `.crypt.json` and `.crypt.cbor` suffixes of requirement "Output file names", the file encryption tool SHALL strip a trailing `.flightbox` suffix of the output basename, in any letter case, whatever the chosen format, before it appends the suffix of that format. It SHALL strip at most one typed suffix.

#### Scenario: Flightbox suffix stripped for another format
- **WHEN** the tool is run with the output basename `clip.FLIGHTBOX` and the WA-CBOR format, offloaded
- **THEN** it writes `clip.crypt.cbor` and `clip.crypt.cbor.payload`, and no file whose name holds `.flightbox`

#### Scenario: Cryptainer suffix stripped for the flightbox format
- **WHEN** the tool is run with the output basename `clip.crypt.json` and `--format flightbox`
- **THEN** it writes `clip.flightbox`

### Requirement: Read-only test of the link itself on Windows
On Windows, when the file encryption tool checks with `--force` whether an output, or a leftover `<flightbox file>~`, has the read-only attribute, it SHALL read the attributes of that name itself, a symbolic link not being followed, and SHALL not see a directory, or a link to one, as read-only. A symbolic link whose own attributes are not read-only SHALL be replaced or removed, its target being left unchanged.

#### Scenario: Link to a read-only file at the cryptainer path
- **WHEN** on Windows `<output>.crypt.cbor` is a symbolic link to a read-only file, and the tool is run with `-o <output> --format cbor --bundle --force`
- **THEN** it exits with status 0, `<output>.crypt.cbor` is a regular file holding the new cryptainer, and the target of the former link is unchanged and still read-only

#### Scenario: Link to a read-only file at the leftover temporary flightbox file
- **WHEN** on Windows `<output>.flightbox~` is a symbolic link to a read-only file, and the tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 0, writes `<output>.flightbox`, leaves no `<output>.flightbox~`, and the target of the former link is unchanged and still read-only

## MODIFIED Requirements

### Requirement: Search for free sibling names
When the file encryption tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails because the name exists, whatever that name is (a symbolic link to nothing or a directory included, on every system), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.json.tmp-000` and `<output>.crypt.json.payload.old-000` are symbolic links to nothing, both outputs exist, and the tool is run with `--force` on a POSIX system
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

#### Scenario: Directories at the first names
- **WHEN** `<output>.crypt.cbor.tmp-000`, `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are empty directories, the payload file exists, and the tool is run with `--format cbor --force`, on Windows as on POSIX systems
- **THEN** it exits with status 0, uses the names numbered `001`, and the three directories are unchanged and still empty

#### Scenario: Unwritable directory
- **WHEN** a user other than root runs the tool on a POSIX system with `-o box/out --format cbor`, `box` having the permissions `0500`
- **THEN** it exits with status 1 and `Error: cannot create box/out.crypt.cbor.payload (temporary file)` followed by the hint, and creates no file
