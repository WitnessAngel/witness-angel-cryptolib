## ADDED Requirements

### Requirement: Output basenames of the host tools naming a data stream on Windows
On Windows, the native file encryption tool SHALL refuse an output basename whose last component, after the NFC conversion and the removal of a typed suffix, holds `:`, with `Error: invalid output basename` and exit status 1, before reading its input or creating any file. A basename taken from `INPUT_FILE` SHALL follow the same rule. A colon in the directory part SHALL be left to the system.

#### Scenario: Colon in the file name
- **WHEN** the native tool is run on Windows with `-o existing:hidden`, `existing` being a file, once per format
- **THEN** it exits with status 1 and `Error: invalid output basename`, creates no file, and `existing` is unchanged, with no new data stream

#### Scenario: Drive in the directory part
- **WHEN** the native tool is run on Windows with `-o <drive>:\<directory>\clip`, the directory existing
- **THEN** it writes its outputs in that directory, as before
