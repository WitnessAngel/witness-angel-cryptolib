## ADDED Requirements

### Requirement: Outputs of the host tools written through temporary files
For the cryptainer formats, with or without `--force`, the file encryption tool SHALL write the payload file and the cryptainer file to new files `<final path>.tmp-NNN`, next to their final paths, and rename them only once complete and flushed, the payload file first. Without `--force`, a rename SHALL NOT replace a file. An output that appeared during the run SHALL be left unchanged, and the run SHALL fail with `Error: <path> already exists (use --force to overwrite it)`.

#### Scenario: Successful run without --force
- **WHEN** the tool is run without `--force` in a directory holding neither output, once per enabled document format
- **THEN** it exits with status 0, and the directory holds the cryptainer file and the payload file of that format, and no `.tmp-NNN` file

#### Scenario: Output appearing during the run
- **WHEN** the tool is run without `--force`, and another process creates `<output>.crypt.json` while the tool reads its input
- **THEN** it exits with status 1 and the error `Error: <output>.crypt.json already exists (use --force to overwrite it)`
- **AND** that file is unchanged, and neither `<output>.crypt.json.payload` nor any `.tmp-NNN` file is left

#### Scenario: Rename without replacement in each build
- **WHEN** the native tool and the `wasm32-wasip1` tool are each run without `--force`, and `<output>.crypt.cbor` is created by another process while the tool reads its input
- **THEN** both exit with status 1, leave that file unchanged, and leave no `.tmp-NNN` file

#### Scenario: Leftover temporary file
- **WHEN** `<output>.crypt.json.payload.tmp-000` exists, and the tool is run without `--force`
- **THEN** it exits with status 0, writes both outputs, and `<output>.crypt.json.payload.tmp-000` is unchanged

#### Scenario: No free temporary name
- **WHEN** the names `.tmp-000` to `.tmp-999` of the payload file are all taken, and the tool is run without `--force`
- **THEN** it exits with status 1, prints `Error: cannot create <payload file> (temporary file)` and the hint that the `.tmp-NNN` files left by interrupted runs can be deleted, and creates no file

### Requirement: Interrupted runs of the host tools
A run of the file encryption tool interrupted at any point (Ctrl-C, SIGTERM, a kill, a power loss) SHALL NOT leave a partially written file at the path of the cryptainer file, of the payload file or of the flightbox file. It can leave `<final path>.tmp-NNN` files, a `<flightbox file>~` file, and with `--force` a `<payload file>.old-NNN` file. The tool SHALL install no signal handler to delete them.

#### Scenario: Run killed while reading its input
- **WHEN** the tool, run without `--force` on an input read from a pipe that stays open, is killed once its payload temporary file exists, once per enabled document format
- **THEN** neither the cryptainer file nor the payload file exists, and every new file is named `<final path>.tmp-NNN`

#### Scenario: Forced run killed while reading its input
- **WHEN** both outputs exist, and the tool run with `--force` is killed in the same way
- **THEN** both outputs are unchanged, and every new file is named `<final path>.tmp-NNN`

#### Scenario: Flightbox file killed while written
- **WHEN** the tool, run with `--format flightbox` on such an input, is killed once `<output>.flightbox~` exists
- **THEN** no `<output>.flightbox` exists, and `<output>.flightbox~` is the only new file

### Requirement: Directory that the host tools cannot open for its synchronization
On POSIX systems, when the native file encryption tool cannot open the directory of its outputs to synchronize it because of its permissions (`EACCES`, `EPERM`), it SHALL take it as nothing to synchronize, as with `EINVAL`, and succeed. Any other failure to synchronize that directory SHALL still give `Error: cannot synchronize the directory of <file>` and exit status 1, the outputs being kept.

#### Scenario: Write-only drop-box directory
- **WHEN** a user other than root runs the native tool with `-o box/out`, `box` having the permissions `0300`, once per format of the build (`json`, `cbor`, `flightbox`), with and without `--force`
- **THEN** each run exits with status 0, prints the paths of its outputs, and the outputs are complete

### Requirement: Search for free sibling names of the host tools
When the file encryption tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails with `ErrorKind::AlreadyExists`, whatever that name is (a symbolic link to nothing included), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.cbor.payload.tmp-000` and `<output>.crypt.cbor.payload.old-000` are symbolic links to nothing, the payload file exists, and the native tool is run with `--force` on a POSIX system
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

### Requirement: Read-only leftover temporary flightbox file of the host tools
On Windows, with `--force --format flightbox`, the native file encryption tool SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the native tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged
