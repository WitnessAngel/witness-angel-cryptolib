## ADDED Requirements

### Requirement: Write failures of encrypt reported without a traceback
When `flightbox encrypt` fails to create, write, replace or rename one of its files (for example a read-only target replaced with `--force`), it SHALL exit with a non-zero status and an error message naming the file and the reason, without a traceback.

#### Scenario: Read-only flightbox file replaced with --force
- **WHEN** `flightbox encrypt data.bin -o x --format flightbox --force` is run on Windows while `x.flightbox` has the read-only attribute
- **THEN** the command fails with an error naming `x.flightbox`, without a traceback, `x.flightbox` keeps its former bytes, and no `x.flightbox~` is left

#### Scenario: Read-only cryptainer file replaced with --force
- **WHEN** `flightbox encrypt data.bin -o x --force` is run while `x.crypt.json` has the read-only attribute (Windows) or the mode `0444` (POSIX) and `x.crypt.json.payload` exists
- **THEN** the command fails with an error naming `x.crypt.json`, without a traceback, and `cryptainer decrypt x.crypt.json` still gives the previous content
