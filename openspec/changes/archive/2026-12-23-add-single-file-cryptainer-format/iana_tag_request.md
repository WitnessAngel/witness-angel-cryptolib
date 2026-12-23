# CBOR tag registration request: flightbox file label

Text for the maintainer to submit to IANA (task 0.2), for a tag in the "First Come First Served" range of the "CBOR Tags" registry (RFC 8949 section 9.2), through the IANA protocol assignment form (https://www.iana.org/form/protocol-assignment), registry "Concise Binary Object Representation (CBOR) Tags".

Registry state checked on 2026-12-17 in `https://www.iana.org/assignments/cbor-tags/tags.csv`: the range 1463894561-1482048303 is unassigned. The tag just below it, 1463894560, was assigned after the previous check of 2026-12-10, so this range is in use and the request should not wait. Checked again on 2026-12-18: the range 1463894561-1482048303 is still unassigned.

## Fields

- Tag: 1463894867 (0x57414353, the ASCII bytes `WACS`)
- Data Item: byte string
- Semantics: Witness Angel flightbox file: a CBOR Sequence holding a cryptainer document, its payload ciphertext as byte strings, and later cryptainer documents; for use with RFC 9277 (CBOR Sequence label `D9 D9 F8 DA 57 41 43 53 43 42 4F 52`)
- Reference: Flightbox file format specification, https://github.com/WitnessAngel/witness-angel-cryptolib/blob/main/docs/specifications/flightbox_file_format.md
- Point of contact: the maintainer of witness-angel-cryptolib (name and email to fill in at submission)
- Template: none

## Notes for the submission

- The specification must be reachable at the reference URL when IANA reviews the request; until it is merged to `main`, a permanent link to a commit of the branch can be given instead.
- RFC 9277 section 2.3 describes this use of a tag: tag 55800 enclosing the registered tag, enclosing the byte string `BOR`.
- Once the tag is assigned, record the date in design.md (D2) and in the format specification, before the fixtures of task 8.3 are generated.
