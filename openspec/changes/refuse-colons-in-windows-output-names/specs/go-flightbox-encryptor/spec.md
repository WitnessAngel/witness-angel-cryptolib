## ADDED Requirements

### Requirement: Output basenames naming a data stream on Windows
On Windows, the file encryption tool SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file, also for a basename taken from `INPUT_FILE`. `flightbox.EncryptToFiles` SHALL refuse such a basename with `ErrInvalidArgument` at the location `basename`, creating no file.

#### Scenario: Colon in the file name given to the tool
- **WHEN** the tool is run on Windows with `-o existing:hidden`, `existing` being a file, once per format
- **THEN** it exits with status 1 and `Error: invalid output basename`, creates no file, and `existing` is unchanged, with no new data stream

#### Scenario: Colon in the basename given to the library
- **WHEN** `EncryptToFiles` is called on Windows with the basename `input.bin:hidden`, `input.bin` existing, for each layout
- **THEN** it returns `ErrInvalidArgument` at `basename`, and `input.bin` has no new data stream

#### Scenario: Colon on POSIX systems
- **WHEN** the tool is run on Linux with `-o rec_20:43`
- **THEN** it writes `rec_20:43.crypt.json` and its payload file, as before
