## ADDED Requirements

### Requirement: Corpus documents load with the strict reader
Every Extended JSON document asset of the corpus, cryptoconfs and cryptainers of every generation included, and every
readable Extended JSON key ciphertext of its cryptainers, SHALL load with the strict Extended JSON reading rules. The
corpus checks SHALL load document assets with these rules. A fixture refused by them SHALL NOT be modified or removed
to make it pass.

#### Scenario: Corpus run under the strict reader
- **WHEN** the compatibility test suite runs
- **THEN** every Extended JSON document asset and every readable Extended JSON key ciphertext loads with the strict
  reading rules, and every decryption scenario passes, the key structures revealed by decryption being read strictly

#### Scenario: Refused fixture detected
- **WHEN** the corpus checks run on a temporary copy of the corpus in which an Extended JSON cryptainer asset holds a
  key twice, its sidecar digest being updated
- **THEN** the checks fail for that fixture, naming the duplicate key
