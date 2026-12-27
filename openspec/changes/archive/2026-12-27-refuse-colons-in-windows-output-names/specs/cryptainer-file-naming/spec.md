## ADDED Requirements

### Requirement: Cryptainer basenames naming a data stream on Windows
On Windows, `is_file_basename()` SHALL return `False` for a name holding `:`, so that `flightbox encrypt` refuses such an output basename, given with `-o` or taken from the input file name, as a usage error before creating any file. On other systems, `:` SHALL stay an ordinary character of basenames.

#### Scenario: Colon in the output basename
- **WHEN** `flightbox encrypt` is run on Windows with `-o ab:c`
- **THEN** it fails with a usage error naming the output basename, and no file is created in the storage directory

#### Scenario: Colon on POSIX systems
- **WHEN** `is_file_basename("rec_20:43")` is called on Linux
- **THEN** it returns `True`
