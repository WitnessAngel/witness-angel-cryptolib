## ADDED Requirements

### Requirement: Permissions of the outputs of the host tools
On POSIX systems, the file encryption tool of a native build SHALL create its outputs, in every format, with the permissions `0644` narrowed by the umask. There is one exception: with `--force`, an output that replaces an existing regular file SHALL have exactly that file's permission bits from its creation on. A symbolic link at an output path SHALL NOT be followed: it is replaced by a regular file with the default permissions, and its target is left unchanged.

#### Scenario: Private outputs stay private
- **WHEN** `<output>.crypt.json` and `<output>.crypt.json.payload` have the permissions `0600`, and the tool is run over them with `--force` under the umask `022`
- **THEN** it exits with status 0, and both new files have the permissions `0600`

#### Scenario: Exact bits, whatever the umask
- **WHEN** both outputs have the permissions `0664`, and the tool is run over them with `--force` under the umask `077`
- **THEN** both new files have the permissions `0664`

#### Scenario: An output that replaces nothing
- **WHEN** the tool is run under the umask `000`, without `--force` in an empty directory, then with `--force` after the payload file is deleted
- **THEN** the outputs of the first run, and the payload file of the second run, have the permissions `0644`

#### Scenario: Symbolic links at the output paths
- **WHEN** the cryptainer file and the payload file are symbolic links to files with the permissions `0666`, and the tool is run with `--force`
- **THEN** both paths hold regular files with the default permissions, and the targets keep their content and their permissions `0666`

#### Scenario: Flightbox files
- **WHEN** `<output>.flightbox` has the permissions `0600`, and the tool is run with `--format flightbox` and `--force`
- **THEN** `<output>.flightbox~` has the permissions `0600` while the payload is written, and so has the new `<output>.flightbox`

### Requirement: Read-only outputs of the host tools
On Windows, with `--force`, the file encryption tool of a native build SHALL refuse to replace an output that has the read-only attribute and is not a directory. This covers the cryptainer file, the payload file (also the one that `--bundle` deletes) and the flightbox file. It SHALL print `Error: cannot replace <path> (read-only file)`, the cryptainer file being checked first, and exit with status 1. No file SHALL have been moved aside, and every existing output SHALL be unchanged.

#### Scenario: Read-only payload file
- **WHEN** `<output>.crypt.cbor.payload` is read-only, and the tool is run with `--force`
- **THEN** it exits with status 1 and the error `Error: cannot replace <output>.crypt.cbor.payload (read-only file)`
- **AND** both previous outputs are unchanged, and no `.tmp-NNN` or `.old-NNN` file is left

#### Scenario: Read-only cryptainer file
- **WHEN** `<output>.crypt.json` is read-only, and the tool is run with `--force`, then with `--force --bundle`
- **THEN** each run exits with status 1 and the error `Error: cannot replace <output>.crypt.json (read-only file)`, and the previous outputs are unchanged

#### Scenario: Read-only payload file beside a bundled cryptainer
- **WHEN** `<output>.crypt.json.payload` is read-only, and the tool is run with `--force --bundle`
- **THEN** it exits with status 1, the error names that payload file with ` (read-only file)`, and the payload file still exists

#### Scenario: Writable again
- **WHEN** the read-only attribute is cleared, and the same command is run again
- **THEN** it exits with status 0 and replaces the outputs, leaving no other file
