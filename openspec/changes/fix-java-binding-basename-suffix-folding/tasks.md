## 1. Tests first

- [ ] 1.1 Add the cases of design D3 to `ports/bindings/java/flightbox/src/portableTest/java/org/witnessangel/flightbox/CryptainerFilesTest.java`: `normalizeCryptainerBasename` of `İzmir.crypt` and `İzmir.CRYPT.CBOR` (U+0130) gives `İzmir`, of `Straße.Flightbox` gives `Straße`, of `Clip.FLİGHTBOX` and `Clip.flıghtbox` (U+0131) is unchanged; `cryptainerFileName("İzmir.crypt", DocumentFormat.CBOR)` gives `İzmir.crypt.cbor`, `flightboxFileName("İzmir.crypt")` gives `İzmir.flightbox`; `encryptToFiles` with the basename `İzmir.crypt`, offloaded in WA-CBOR, writes `İzmir.crypt.cbor` and `İzmir.crypt.cbor.payload`; `normalizeCryptainerBasename` of `Cafe` followed by U+0301 and `.crypt` gives `Caf` followed by U+00E9 (design D2). Write the non-ASCII characters as `\u` escapes, so that the source does not depend on the compiler encoding. Verified by the `İzmir` and NFD cases failing today (`İzmir.crypt` unchanged, `İzmir.crypt.crypt.cbor` written, the NFD basename returned decomposed), and the others passing.

## 2. Implementation

- [ ] 2.1 D1 and D2: in `ports/bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerFiles.java`, make `normalizeCryptainerBasename()` compare the tail of the basename with each suffix of `STRIPPED_SUFFIXES`, folding `A` to `Z` only, without `toLowerCase` nor `regionMatches(true, ...)`; start it with `nfcName(basename)` and drop the `nfcName()` call of `fileNameStem()`; update its Javadoc to say that the basename is converted to NFC and that only ASCII letters are folded. Verified by 1.1 passing, with the existing cases of `basenamesAreNormalizedInAnyLetterCase`, `flightboxFileNamesStripSuffixesInAnyLetterCase` and `cryptainerFileNamesStripSuffixesInAnyLetterCase`, `cryptainerFileNamesAreInNfc` and `filesGetNfcNamesInTheGivenDirectory`.

## 3. Documentation

- [ ] 3.1 `ports/bindings/java/README.md`, paragraph on the naming rules of `CryptainerFiles.encryptToFiles` (after the first example): list `.flightbox` with `.crypt`, `.crypt.json` and `.crypt.cbor`, and say that only ASCII letters are folded (JV-PAR-2); in the section on `normalizeCryptainerBasename`, say that it converts the basename to NFC first (JV-PAR-5). Verified by review against the code and the README section on `normalizeCryptainerBasename`.
- [ ] 3.2 `docs/flightbox_specifications/flightbox_encryptor_specification.md` §10.5, first item of "What differs from the Rust profile": the Java layer writes the payload ciphertext to the `OutputStream` given to `createOffloaded`, during each chunk call and at finalization, and `finalizeCryptainer()` returns the document in a `FinishedCryptainer`, the JNI layer returning `byte[]` (JV-PAR-3). Verified by review against §10.7 and `ports/bindings/README.md`.
- [ ] 3.3 CHANGELOG, Development section: the Java helpers strip the cryptainer suffixes of basenames holding a character whose lowercase form is longer (such as `İzmir.crypt`, which gave `İzmir.crypt.crypt.cbor`), folding ASCII letters only, and `normalizeCryptainerBasename` returns the NFC form of the basename, as in the Go, TypeScript and Swift bindings. Verified by review.

## 4. Verification

- [ ] 4.1 Run the Gradle checks of the JVM modules (`ports/bindings/java/build_and_test_java_bindings.sh`, or tox `java_flightbox`), on Windows or in WSL. Verified by no failure, the portable tests running on JDK 11 and JDK 25.
- [ ] 4.2 If an Android emulator is available, run `run_android_emulator_tests.sh`, which runs the portable tests as instrumented tests; otherwise record that they were not run. Verified by no failure, or by the note.
- [ ] 4.3 Run `openspec validate fix-java-binding-basename-suffix-folding --strict`. Verified by it passing.
