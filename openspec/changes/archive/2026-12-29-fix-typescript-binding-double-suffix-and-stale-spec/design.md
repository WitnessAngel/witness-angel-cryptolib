## Context

See proposal.md for the findings. In `ports/bindings/typescript/src/node_files.ts`, `encryptToFiles` computes `const stem = normalizeCryptainerBasename(basename)`, which converts to NFC (unless the name holds an unpaired surrogate) and removes one typed suffix. It refuses an empty stem, `.`, `..`, a separator or NUL, and a colon on Windows. It then builds `path.join(outputDirectory, flightboxFileName(stem))` or `path.join(outputDirectory, cryptainerFileName(stem, documentFormat))`. Both functions of `src/file_names.ts` start with `normalizeCryptainerBasename` again, so a stem that still ends in a typed suffix loses it too.

Go (`files.go`: `isFileNameStem(NormalizeCryptainerBasename(basename))`, then `CryptainerFileName(basename, ...)`), Java and Swift (`CryptainerFiles.encryptToFiles`, from `basename`) normalize once.

## Goals / Non-Goals

**Goals:**
- `encryptToFiles` writes the names that `cryptainerFileName(basename, format)`, `cryptainerFileName(...) + OFFLOADED_PAYLOAD_SUFFIX` and `flightboxFileName(basename)` give, the names of the other bindings, and checks the stem those names are built from.
- `typescript-flightbox-bindings` describes the API that the code and `flightbox-encryptor-api` describe.

**Non-Goals:**
- Folder sync failures for lack of permission, and the folder sync of the inline and offloaded layouts (TS-PAR-4), and the UNC current folder of the WASI launchers (TS-PAR-5). These are arbitration items of the report.
- The public name functions, which already remove one suffix and are unchanged.

## Decisions

### D1. Names built from the checked stem

`encryptToFiles` builds the file names by appending the suffix to `stem`: `stem + CRYPTAINER_SUFFIXES[documentFormat]` for the cryptainer file (the payload file adding `OFFLOADED_PAYLOAD_SUFFIX` as today), and `stem + FLIGHTBOX_FILE_SUFFIX` for the flightbox file. A private helper of `file_names.ts` can do this, used by both `encryptToFiles` and the exported functions, so the suffix table stays in one place. The format check of `cryptainerFileName` is not needed here, since `checkCreation` has already checked the format.

Alternative: call `cryptainerFileName(basename, ...)` and `flightboxFileName(basename)` from the original basename, as Go, Java and Swift do. That gives the same names but converts and strips twice, once for the check and once for the name. D1 makes the checked string and the named string the same by construction, which is what the requirement "Node.js helper file names" asks for.

### D2. Documentation of the colon refusal

The refusal already exists and is tested (`tests/node/files.test.ts`, "refuses a basename with a colon on Windows"). This change adds:
- a sentence to the JSDoc of `EncryptToFilesParameters.basename` and of `encryptToFiles`;
- a sentence to the README paragraph on `encryptToFiles`;
- the requirement "Colons in Node.js basenames on Windows".

The test gains a loop over the three layouts, to match the requirement's scenario.

### D3. Spec rewrite instead of new requirements

"Metadata as JavaScript values", "Limits as a typed object" and "Options as a typed object" are short enough to be MODIFIED in full in the delta. Adding new requirements beside them would leave the stale statements in the main spec. The added scenarios ("Metadata from WA-CBOR bytes", "Metadata as an option", "Removed location option") describe behaviour that the code already has. `tests/shared/api.test.ts` already tests most of it: the retired options at lines 305-315, and the tree/WA-CBOR identity at line 298. Task 1.3 checks each scenario against an existing test and adds the missing ones.

## Risks / Trade-offs

- [A caller relying on the old names for basenames ending in two typed suffixes] → those names did not match the binding's own name functions nor any other port. Such basenames are rare, and the CHANGELOG states the change.
- [A stem such as `.crypt` (from `.crypt.crypt`) is now used] → it is a valid file name, and the other ports use it too. Only the stem left after removing one suffix must be non-empty and not `.` or `..`.
