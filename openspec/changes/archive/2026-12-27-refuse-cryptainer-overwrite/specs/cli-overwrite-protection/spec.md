## ADDED Requirements

### Requirement: Targets appearing while encrypt runs are not overwritten
Without `--force`, a target file of `encrypt` which does not exist when the command checks its targets, but which
appears before the command creates it (e.g. created by another run of `encrypt` with the same output name), SHALL NOT
be overwritten: the command SHALL fail with a non-zero status and an error on stderr naming that file and mentioning
`--force`, and SHALL leave that file unchanged.

#### Scenario: Two concurrent encryptions to the same name
- **WHEN** two `flightbox encrypt <file> -o report` commands run at the same time on the same cryptainer storage,
  without `--force`
- **THEN** at most one of them succeeds, the other fails with an error naming `report.crypt.json` or
  `report.crypt.json.payload` and mentioning `--force`, and the stored `report.crypt.json` decrypts to the input of
  the command that succeeded
