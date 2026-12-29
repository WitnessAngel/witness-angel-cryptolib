## Why

The parity review of the TypeScript binding (`___REVIEW_PARITY_TYPESCRIPT.md`, 2026-12-27, commit 8efe9634) found one correctness fault in the Node.js file helper and two places where the `typescript-flightbox-bindings` spec does not match the code. The correct behaviour is already set by rule 14 of §11.1 and §10.7 of the encryptor specification, by `flightbox-encryptor-api`, and by the other bindings:

- **TS-PAR-1 (P2, run).** `encryptToFiles` (`ports/bindings/typescript/src/node_files.ts`) normalizes the basename into a stem and checks it. It then names the files with `cryptainerFileName(stem, ...)` and `flightboxFileName(stem)`, which normalize again and strip a second typed suffix. Measured on Windows with a scratch build of the binding:
  - the basename `clip.crypt.json.crypt` writes `clip.crypt.json` inline;
  - `clip.crypt.crypt` writes `clip.flightbox` in the flightbox layout;
  - `.crypt.crypt` writes `.crypt.json` and `.flightbox`, files with an empty stem, although the basename `.crypt` is refused.

  Go (`EncryptToFiles`), Java and Swift (`CryptainerFiles.encryptToFiles`), and TypeScript's own `cryptainerFileName(basename, format)` and `flightboxFileName(basename)`, all remove one suffix: `clip.crypt.json.crypt.json`, `clip.crypt.flightbox`, `.crypt.crypt.json`. The README says that these functions "give these names", so a caller who looks for the files with them does not find them.
- **TS-PAR-2 (P3, read).** In `typescript-flightbox-bindings`:
  - "Metadata as JavaScript values" still offers metadata "as WA-CBOR bytes in a separate option";
  - "Options as a typed object" still lists a ciphertext location option;
  - the "Defaults" scenario of "Limits as a typed object" still expects an inline ciphertext from the options.

  Since `unify-flightbox-encryptor-apis`, the code takes metadata as a `CryptainerMetadata` argument, built from a tree or from WA-CBOR bytes, and the creation call chooses the location. It refuses the `ciphertextLocation`, `metadata` and `metadataCbor` options, as `flightbox-encryptor-api` and §10.7 require. The two main specs contradict each other.
- **TS-PAR-3 (P3, read).** On Windows, `encryptToFiles` refuses a basename whose stem holds `:` (an NTFS alternate data stream), with the invalid-argument error at `basename`, and `tests/node/files.test.ts` tests it. No requirement, README paragraph or JSDoc says so, whereas Go has a requirement for the same refusal.

## What Changes

- `encryptToFiles` names its files from the stem it has checked, without normalizing it again. One trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` is removed, as by `cryptainerFileName(basename, format)` and `flightboxFileName(basename)`, so `clip.crypt.json.crypt` gives `clip.crypt.json.crypt.json` and `.crypt.crypt` gives `.crypt.crypt.json`.
- A new requirement of `typescript-flightbox-bindings`, "Node.js helper file names", states that the files are named as the exported name functions name them, with one suffix removed. It has scenarios for a basename holding two typed suffixes, in each layout.
- A new requirement of `typescript-flightbox-bindings`, "Colons in Node.js basenames on Windows", states the existing refusal, with scenarios for Windows and POSIX systems.
- The requirements "Metadata as JavaScript values", "Options as a typed object" and "Limits as a typed object" of `typescript-flightbox-bindings` are rewritten to describe the current API: a metadata argument built from a tree or from WA-CBOR bytes, the two options `documentFormat` and `payloadProcessingSliceSize`, the removed options refused, and no ciphertext location among the defaults.
- `ports/bindings/typescript/README.md` and the JSDoc of `encryptToFiles` and `EncryptToFilesParameters.basename` mention the colon refusal, and the CHANGELOG records the corrected file names.

No format, API signature or status change. File names change only for basenames ending in two typed suffixes, which were misnamed before.

## Capabilities

### New Capabilities

(none)

### Modified Capabilities

- `typescript-flightbox-bindings`: the names of the files written by the Node.js helper for a basename holding several typed suffixes, the Windows colon refusal of that helper, and the description of metadata, options and limits.

## Impact

- Code: `ports/bindings/typescript/src/node_files.ts` (`encryptToFiles`; JSDoc of `encryptToFiles` and `EncryptToFilesParameters.basename`).
- Tests: `ports/bindings/typescript/tests/node/files.test.ts`.
- Docs: `openspec/specs/typescript-flightbox-bindings/spec.md` (through this change's delta), `ports/bindings/typescript/README.md`, CHANGELOG.
- Order: independent of the pending changes. None of them touches `ports/bindings/typescript/src/` or `typescript-flightbox-bindings`. The Windows colon of the WASI build of the Rust tools (RS-PAR-3) is handled by `fix-rust-port-windows-renames-and-sibling-names`.
