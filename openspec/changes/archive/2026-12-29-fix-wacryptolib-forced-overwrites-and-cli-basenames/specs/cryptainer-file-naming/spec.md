## ADDED Requirements

### Requirement: NUL in cryptainer basenames
`is_file_basename()` SHALL return `False` for a name holding the NUL character, on every system, so that `flightbox encrypt` refuses such an output basename as a usage error before creating any file.

#### Scenario: NUL in the output basename
- **WHEN** `flightbox encrypt data.bin -o "a<NUL>b"` is run, `<NUL>` being the character U+0000
- **THEN** it fails with a usage error naming the output basename, without a traceback, and no file is created in the storage directory

#### Scenario: NUL in a basename check
- **WHEN** `is_file_basename("a\x00b")` is called
- **THEN** it returns `False`
