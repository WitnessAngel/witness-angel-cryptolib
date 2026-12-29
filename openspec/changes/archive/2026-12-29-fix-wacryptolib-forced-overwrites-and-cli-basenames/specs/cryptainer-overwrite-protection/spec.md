## ADDED Requirements

### Requirement: Unwritable targets refused before overwriting
When overwriting is requested, a library function writing an Extended JSON or WA-CBOR cryptainer SHALL refuse an existing cryptainer file or payload file that cannot be opened for writing, and, on Windows, a function writing a flightbox file SHALL refuse an existing one with the read-only attribute, with a `PermissionError` naming it, before any random draw and before any file is written.

#### Scenario: Read-only cryptainer file overwritten
- **WHEN** a file is encrypted with an offloaded payload to `x.crypt.json`, requesting overwriting, while a previous `x.crypt.json` with the read-only attribute (Windows) or the mode `0444` (POSIX) and its `x.crypt.json.payload` exist
- **THEN** the call fails with a `PermissionError` naming `x.crypt.json`, both files keep their former bytes, and the previous cryptainer still decrypts

#### Scenario: Read-only payload file overwritten
- **WHEN** the same call is made while only `x.crypt.json.payload` is read-only
- **THEN** the call fails with a `PermissionError` naming `x.crypt.json.payload`, and both files keep their former bytes

#### Scenario: Read-only flightbox file on Windows
- **WHEN** an encryption stream to `x.flightbox` is created on Windows, requesting overwriting, while `x.flightbox` has the read-only attribute
- **THEN** the creation fails with a `PermissionError` naming `x.flightbox`, no `x.flightbox~` is created, and `x.flightbox` keeps its former bytes

### Requirement: Leftover temporary files deleted, not followed
When overwriting is requested, an existing temporary file `<name>~` that is not a directory SHALL be deleted as a directory entry, a symbolic link being removed and its target left untouched, and the temporary file SHALL then be created exclusively. A directory at that name SHALL be refused.

#### Scenario: Symbolic link at the temporary name of a flightbox file
- **WHEN** an encryption stream to `x.flightbox` is created and finalized, requesting overwriting, while `x.flightbox~` is a symbolic link to a file outside the directory
- **THEN** the link's target keeps its former bytes, and `x.flightbox` is a regular file holding the new flightbox file

#### Scenario: Symbolic link at the savegame name of a document cryptainer
- **WHEN** an encryption stream to `x.crypt.json` dumping an initial cryptainer is created, requesting overwriting, while `x.crypt.json~` is a symbolic link to a file outside the directory
- **THEN** the link's target keeps its former bytes, and `x.crypt.json~` is a regular file holding the initial cryptainer

#### Scenario: Directory at the temporary name
- **WHEN** an encryption stream to `x.flightbox` is created, requesting overwriting, while `x.flightbox~` is a directory
- **THEN** the creation fails with an `OSError` naming `x.flightbox~`, and the directory is left as it was
