## MODIFIED Requirements

### Requirement: Output durability and file names
The payload file SHALL be created only once the encryptor exists, so that a refused profile or metadata leaves no file. Each output SHALL be flushed to its storage device before it is renamed or reported, and on POSIX systems the directory synchronized once the outputs are in place, unless its permissions forbid opening it (`EACCES`, `EPERM`). File names may hold any Unicode characters, also on Windows; an argument that is not valid Unicode is a usage error.

#### Scenario: Directory that cannot be synchronized
- **WHEN** the synchronization of the directory of the outputs fails once they are in place, for another reason than the permissions of the directory
- **THEN** the tool exits with a non-zero status, reports that it cannot synchronize the directory, and keeps the outputs

#### Scenario: Write-only drop-box directory
- **WHEN** a user other than root runs the tool with `-o box/out`, `box` having the permissions `0300`, once per format (`json`, `cbor`, `flightbox`), with and without `--force`
- **THEN** each run exits with status 0, prints the paths of its outputs, and the outputs are complete

#### Scenario: Refused metadata leaves no file
- **WHEN** the tool is run with a metadata file that the encryptor refuses
- **THEN** it exits with a non-zero status, reports the metadata error, and no output file is created

## ADDED Requirements

### Requirement: Outputs written through temporary files
For the cryptainer formats, with or without `--force`, the file encryption tool SHALL write the payload file and the cryptainer file to new files `<final path>.tmp-NNN`, next to their final paths, and rename them only once complete and flushed, the payload file first. Without `--force`, a rename SHALL NOT replace a file. An output that appeared during the run SHALL be left unchanged, and the run SHALL fail with `Error: <path> already exists (use --force to overwrite it)`.

#### Scenario: Successful run without --force
- **WHEN** the tool is run without `--force` in a directory holding neither output, once per document format
- **THEN** it exits with status 0, and the directory holds the cryptainer file and the payload file of that format, and no `.tmp-NNN` file

#### Scenario: Output appearing during the run
- **WHEN** the tool is run without `--force`, and another process creates `<output>.crypt.json` while the tool reads its input
- **THEN** it exits with status 1 and the error `Error: <output>.crypt.json already exists (use --force to overwrite it)`
- **AND** that file is unchanged, and neither `<output>.crypt.json.payload` nor any `.tmp-NNN` file is left

#### Scenario: Cryptainer that cannot be renamed
- **WHEN** the tool is run without `--force`, the payload file is renamed, and the rename of the cryptainer file then fails
- **THEN** it exits with a non-zero status, and neither output nor any `.tmp-NNN` file is left

#### Scenario: No free temporary name
- **WHEN** the names `.tmp-000` to `.tmp-999` of the payload file are all taken, and the tool is run without `--force`
- **THEN** it exits with status 1, prints `Error: cannot create <payload file> (temporary file)` and the hint that the `.tmp-NNN` files left by interrupted runs can be deleted, and creates no file

### Requirement: Interrupted runs
A run of the file encryption tool interrupted at any point (Ctrl-C, SIGTERM, a kill, a power loss) SHALL NOT leave a partially written file at the path of the cryptainer file, of the payload file or of the flightbox file. It can leave `<final path>.tmp-NNN` files, a `<flightbox file>~` file, and with `--force` a `<payload file>.old-NNN` file. The tool SHALL install no signal handler to delete them.

#### Scenario: Run killed while reading its input
- **WHEN** the tool, run without `--force` on an input read from a pipe that stays open, is killed once its payload temporary file exists, once per document format
- **THEN** neither the cryptainer file nor the payload file exists, and every new file is named `<final path>.tmp-NNN`

#### Scenario: Flightbox file killed while written
- **WHEN** the tool, run with `--format flightbox` on such an input, is killed once `<output>.flightbox~` exists
- **THEN** no `<output>.flightbox` exists, and `<output>.flightbox~` is the only new file

### Requirement: Search for free sibling names
When the file encryption tool looks for a free `<path>.tmp-NNN` or `<path>.old-NNN` name, it SHALL go on to the next number when the exclusive creation fails with an error matching `fs.ErrExist`, whatever that name is (a symbolic link to nothing included), leaving it unchanged, and SHALL stop on any other failure.

#### Scenario: Dangling symbolic links at the first names
- **WHEN** `<output>.crypt.json.tmp-000` and `<output>.crypt.json.payload.old-000` are symbolic links to nothing, both outputs exist, and the tool is run with `--force` on a POSIX system
- **THEN** it exits with status 0, uses the names numbered `001`, and both links are unchanged

### Requirement: Read-only leftover temporary flightbox file
On Windows, with `--force --format flightbox`, the file encryption tool SHALL refuse a leftover `<flightbox file>~` that has the read-only attribute with `Error: cannot replace <flightbox file>~ (read-only file)` and exit status 1, before writing anything, and SHALL leave it unchanged.

#### Scenario: Read-only unfinished recording
- **WHEN** `<output>.flightbox~` exists with the read-only attribute, and the tool is run with `-o <output> --format flightbox --force`
- **THEN** it exits with status 1 and that error line, and `<output>.flightbox~` is unchanged
