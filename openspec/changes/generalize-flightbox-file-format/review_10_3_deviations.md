# Task 10.3: deviations between the group 1 documents and the implementations

Date: 2026-12-22. Worktree `wacl-worktrees/fusion`, branch `dev`, at d492d29.

**What was compared.** The group 1 documents, as they stand at d492d29:

- `docs/specifications/flightbox_file_format.md`: the status line, §5.1 and §11;
- `docs/flightbox_specifications/flightbox_encryptor_specification.md`:
  - §7.3, §9.2 and §10.2 to §10.7 (the cross-language API table included);
  - rules 14 and 29 of §11.1;
  - §12.3;
- `docs/flightbox_specifications/flightbox_cli_specification.md`: §1.1, §2.5, §3.1 to §3.8, §4.4 to §4.6, §6 and §7.

Task 1.5 speaks of "four documents", but tasks 1.1 to 1.4 name three; 1.1 and 1.2 both edit the format specification. No fourth document was found. Fixed on 2026-12-22: task 1.5 now says three.

These documents were compared with:

- C: library and tools;
- Rust: `wa_flightbox`, plus the host tools, native and `wasm32-wasip1`;
- Go: library, `EncryptToFiles` and the tools;
- the bindings:
  - `native_rust_ffi` and the WebAssembly crate;
  - TypeScript, with its Web Streams adapter and Node.js helper;
  - Java: library, `CryptainerFiles`, CLI and test driver;
  - Swift: library, `CryptainerFiles` and `host_tools`;
- the golden flightbox cases.

**Method.** Each normative statement about writing flightbox files was read against the code, with Grep and Read only. Nothing was built or run.

- A deviation is listed only when it has one of two forms:
  - a doc statement, plus the code line that contradicts it;
  - a doc statement with no implementation.
- Paths are relative to the repository root. Code paths use these abbreviations:
  - `c/` for `ports/reimplementations/c-language/`;
  - `rust/` for `ports/reimplementations/rust/`;
  - `go/` for `ports/reimplementations/go/`;
  - `bindings/` for `ports/bindings/`.
- Doc line numbers are those at d492d29.
- Doc abbreviations:
  - **FMT** is the format specification;
  - **ENC** is the encryptor specification;
  - **CLI** is the command-line specification.

## Already written into the documents during groups 2 to 9, awaiting the maintainer's agreement

These amendments are in the diff of `docs/` since the group 1 commit e359eb2. The code matches them. They need the maintainer's agreement, not a further change.

| id | document § | amendment | commit | implementations |
|---|---|---|---|---|
| P1 | FMT §11.1 "Document format" (l.374-380) | Go (zero-value options) and Java and Swift (default options) write WA-CBOR whatever the option holds. The C ABI and JNI refuse any non-WA-CBOR format, and the WebAssembly creation takes no format. | 4b8b515 | `go/flightbox/encryptor.go:182-185`; `bindings/java/.../CryptainerEncryptor.java:222`; `bindings/swift/Sources/WAFlightbox/CryptainerEncryptor.swift:250-252`; `bindings/native_rust_ffi/.../binding_core/encryptor.rs:1095-1100`; `bindings/typescript/src/api.ts:231` **Agreed by the maintainer, 2026-12-22:** flightbox files are WA-CBOR only in every port; Extended JSON output stays as it is otherwise. |
| P2 | FMT §11.3 (l.424-426) | When the directory commit fails after the rename, a file helper deletes `<final>`, while a host tool keeps it. | 4b8b515 | the helpers: Go `files.go:243-283`; Java `CryptainerFiles.java:241-285`; Swift `CryptainerFiles.swift:198-233`; Node `node_files.ts:360-367` **Agreed by the maintainer, 2026-12-22.** |
| P3 | FMT §11.3 (l.432-436) | The Java binding renames with `Files.createLink()` then a deletion, its helper uses `Files.move()` on Windows, and it checks then renames on Android 10+ and Android 7. | 4b8b515 | `bindings/java/.../CryptainerFiles.java:397-426` **Agreed by the maintainer, 2026-12-22.** |
| P4 | CLI §7 (l.761, 762 and 766) | The flightbox rows: Rust renames by `link()`/`unlink()`. Rust and Java have the Windows read-only check for flightbox files. Rust, Java and Swift keep the permissions of a replaced flightbox file "like C". | 3f1b412, 40d4739, c9f2603 | see D1 and D3: the "like C" claim of l.762 is inexact **Agreed by the maintainer, 2026-12-22;** the "like C" claim holds since the fix of D1. |

The diff of `docs/` since e359eb2 also holds changes from other changes merged into `dev`, which the maintainer can skip for this task: the NFC rule of 9759642, and the commits 8086023, dd13f19, a6cc7a5, b45c694, 066d10b, 2824a0e, 2d9af0d, daef373, 34a60a7, 66c7585, ecbfddd, b7a4687, e7a8ec4 and ec223d6.

## Deviations

| id | document § | doc statement (short quote) | implementation(s), file:line | nature of the deviation | resolution |
|---|---|---|---|---|---|
| D1 | FMT §11.3 l.438-440; CLI §3.6 step 2 l.394-395; CLI §7 l.762 | With `--force`, the tool "creates `<final>~` exclusively, gives it the permissions of the regular file it replaces", "so that a private recording does not become readable by others"; and "(Rust, Java and Swift behave like C for flightbox files)" | **Rust:** `rust/wa_flightbox_host_tools/src/bin/wa_flightbox_encrypt_file_cli.rs:699-703` creates `~` with `0o644`, and copies the permissions only in `rename()` at :733-738. **Java:** `bindings/java/flightbox-host-tools/.../FlightboxEncryptFileCli.java:815-817` creates it `rw-r--r--`, and `setPosixFilePermissions` runs in `renameOver()` at :897. **Swift:** `bindings/swift/host_tools/Sources/FlightboxHostTools/EncryptFileCommand.swift:148` creates it with `0o644`, and `copyPermissionsOfRegularFile` runs in `rename()` at :178. C (`c/tools/wa_tool_common.c:327-347`) and Go (`go/internal/hosttools/host_tools.go:257-269`) apply the permissions when they create the file. | In Rust, Java and Swift, the recording is readable by others under the umask while it is written, when the file it replaces was private (0600). The permissions are only right after the rename. | **fix code.** Apply the permissions when `~` is created, as C and Go do: the rule protects the recording during writing, which is when it is long-lived. **Done 2026-12-22 (code):** the Rust, Java and Swift tools give `~` the permissions of the replaced regular file when they create it, checked by tests while the file is written. |
| D2 | FMT §11.1 "Chunks" l.352-354; ENC rule 29 l.1691-1692 | "Each call encrypting a payload chunk writes at most one chunk … The bytes of the file thus depend on the sequence of calls, not on the internal buffers of a build"; "writes at most one chunk per chunk call" | **Java:** `bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerEncryptor.java:328-337`. For a read-only heap `ByteBuffer`, `encryptChunk(ByteBuffer)` calls `encryptArrayRange` once per 64 KiB window (`WINDOW_SIZE`, :48). | One `encryptChunk` call of more than 64 KiB writes several chunks, so the file differs from the same call made with a `byte[]` or a direct buffer, and depends on an internal buffer size. | **fix code.** Give the native layer one call, for example by copying into one array or through a direct buffer, or state the overload as a sequence of 64 KiB chunk calls. The call-per-chunk invariant is what the parity tests rely on. **Done 2026-12-22 (code):** a read-only heap buffer is copied whole and encrypted in one native call, checked by `ChunkInputTest.aBufferOfAnyKindIsOneChunkOfAFlightboxFile`. |
| D3 | FMT §11.3 l.428-432; CLI §3.6 l.435-438 | Without replacement, the rename uses "`renameat2()` with `RENAME_NOREPLACE` on Linux, `renamex_np()` with `RENAME_EXCL` on Apple systems, `MoveFileExW()` … on Windows, and elsewhere `link()` then `unlink()`"; FMT names Java as the only exception | **Rust CLI:** `link`/`unlink` on every system (`wa_flightbox_encrypt_file_cli.rs:747-767`), recorded in CLI §7 l.766 only. **Node helper:** `fs.link` on every system (`bindings/typescript/src/node_files.ts:416-418`). **Swift helper on Linux:** `link()` (`bindings/swift/Sources/WAFlightbox/CryptainerFiles.swift:289`; :273 says Glibc does not declare `renameat2`); it uses `renamex_np` on Apple systems. **Swift CLI:** `link()` on Apple systems and Linux, with no `renamex_np` (`EncryptFileCommand.swift:185`, `HostFiles.swift:124-126`). **Java CLI:** `Files.createLink` on every system, Windows included (`FlightboxEncryptFileCli.java:930`), and CLI §7 has no Java row. Consistent: C (`c/tools/wa_tool_common.c:351-405`) and Go (`go/internal/hosttools/rename_without_replacement*.go`). | The normative list names calls that five of the seven file layers do not use. Their result, no replacement, is the same. | **amend doc.** Allow `link()` then `unlink()` on every system where the layer cannot reach the native call, and list the Rust CLI, Node.js, the Swift helper on Linux and the Swift and Java CLIs in FMT §11.3 and CLI §7. These runtimes (no `unsafe` code, Node `fs`, the Glibc module, the JVM) cannot reach `renameat2` or `renamex_np`. **Done 2026-12-22, with the maintainer's agreement:** FMT §11.3 and CLI §3.6 allow `link()` then `unlink()` where the native calls need unsafe code or a shim, naming those layers and the costs (a leftover `~` after a crash between both steps, no write-through on Windows); CLI §7 gains the Java and Swift behaviour; the Swift tool is to use `renamex_np()` on Apple systems, like the Swift helper. |
| D4 | ENC §11.1 rule 14 l.1635-1649 | "When a host implementation creates a file whose name comes from a string given by the caller … it MUST convert that string to … NFC"; exempted: "The C and Rust core libraries" | **Go library:** `EncryptToFiles` (`go/flightbox/files.go:128`), `FlightboxFileName` (:70) and `CryptainerFileName` (:63) only call `NormalizeCryptainerBasename` (`go/internal/hosttools/cryptainer_files.go:21-32`), with no NFC. `go/README.md:106-107` says so on purpose, and :357 says `x/text` is "never imported by the `flightbox` package". Only the Go CLI converts (`go/cmd/wa_flightbox_encrypt_file_cli/main.go:656`). The TypeScript, Java and Swift helpers do convert. | The public Go file helper creates the `.flightbox` (and other) files under names that are not in NFC, and rule 14 does not exempt it. | **amend doc**, adding the Go `flightbox` package to the exemption, or **fix code** by giving `EncryptToFiles` NFC. Keeping `x/text` out of the library is a recorded choice, so the doc is the cheaper fix. **Done 2026-12-22, code fixed with the maintainer's agreement:** `NormalizeCryptainerBasename` of the `flightbox` package converts to NFC (invalid UTF-8 used as given), so `CryptainerFileName`, `FlightboxFileName` and `EncryptToFiles` do; the package already depended on `x/text/unicode/norm` through `internal/hosttools`. Test `TestFileHelpersUseNFCNames`. |
| D5 | FMT §11.1 "Creation" l.337-341 | Step 1 runs "every check of the offloaded creation …, plus those of this section (document format, document sizes)"; only step 2 draws the randomness | **C:** sizes checked in `wa_write_flightbox_file_head` (`c/src/core/wa_cryptainer_encryptor.c:95-105`), called at :202-203, after `wa_cryptainer_base_generate` at :193. **Rust:** `write_flightbox_file_head` checks them (`rust/wa_flightbox/src/core/cryptainer_encryptor.rs:403-411`) after `generate_cryptainer_base` (:217). **Go:** `start()` at `go/internal/core/cryptainer_encryptor.go:145-147`, then the check at :162-171. The bindings inherit the Rust order. | The head holds the wrapped keys, so its size is only known after the draws. The doc's order cannot be implemented. Nothing is written before the check, which is what the "Document sizes" paragraph (l.366) and rule 29 require. | **amend doc.** Move "document sizes" out of step 1, to the start of step 3 ("before anything is written"): the size depends on the drawn keys. **Done 2026-12-22, with the maintainer's agreement:** the size check is step 3 of FMT §11.1, after the draws. |
| D6 | CLI §3.5 l.366-367, applied to flightbox outputs by l.370-374 | "Existence is that of the target of a symbolic link, every port following links: a link to nothing is not an existing output" | For flightbox outputs, without `--force`, Rust, Go, Java and Swift test existence with `lstat`: Rust `path_is_taken` (`wa_flightbox_encrypt_file_cli.rs:665-667`, used at :804); Go `pathIsTaken` (`main.go:534-536`, used at :588); Java `HostTools.pathIsTaken` (`Files.exists(…, NOFOLLOW_LINKS)`, `HostTools.java:243-245`, used at `FlightboxEncryptFileCli.java:1016-1020`); Swift `pathIsTaken` (`lstat`, `HostFiles.swift:101-104`, used at `EncryptFileCommand.swift:473`). C follows links (`wa_tool_file_exists`, `c/tools/wa_flightbox_encrypt_file_cli.c:689-692`). | A dangling link at `<final>` or `<final>~` is refused as "already exists" before the run by four ports. C refuses it later, at the exclusive creation or the no-replace rename. | **amend doc.** For flightbox outputs, any directory entry, a link included, is an existing output. Four ports out of five agree, and refusing before reading is better. **Done 2026-12-22, with the maintainer's agreement:** CLI §3.5 says that a symbolic link, even dangling, is an existing flightbox output, and the C tool now refuses it up front too (`wa_tool_path_is_taken()`, tests `test_wa_encrypt_file_cli_existing_outputs` and `test_flightbox_dangling_link_is_an_existing_output`). |
| D7 | ENC §10.7, table row "Its format and suffix" (C cell) and l.1569-1570 | A flightbox file encryptor's "finished cryptainer gives … `.flightbox` as its cryptainer suffix"; C: `wa_document_format_get_cryptainer_suffix` | **C:** the function takes a format (`c/include/wa_flightbox/wa_document_formats.h:38`), and a flightbox encryptor reports CBOR (`c/src/core/wa_cryptainer_encryptor.c:384-387`), so it gives `.crypt.cbor`. Rust (`cryptainer_encryptor.rs:450-453`), Go (`go/flightbox/encryptor.go:326-331`), TypeScript (`api.ts:336-337`), Java (`FinishedCryptainer.java:73-74`) and Swift (`CryptainerEncryptor.swift:26`) give `.flightbox`. | C has no per-cryptainer suffix getter, and the C cell of the table cannot give `.flightbox`. | **amend doc.** In C, the suffix is `WA_FLIGHTBOX_FILE_SUFFIX` when `wa_cryptainer_encryptor_is_flightbox_file` is true: C has no finished-cryptainer object to carry the getter. **Done 2026-12-22 (code), the maintainer's decision:** C does like the other ports. `wa_cryptainer_encryptor_get_cryptainer_suffix()` (`c/include/wa_flightbox/wa_cryptainer_encryptor.h`), in every state, gives `WA_FLIGHTBOX_FILE_SUFFIX` for a flightbox file encryptor, and `.crypt.json` or `.crypt.cbor` by the document format for the others (NULL for a NULL encryptor). The C cell of the table names it, and §10.7 says that the C encryptor gives the format and the suffix, C having no finished cryptainer object. Checked by the C unit tests `test_encryptor_getters` and `test_wa_flightbox_file_writer`. The host tool still names its outputs before it creates the encryptor, so that it refuses existing outputs before reading anything: it keeps `wa_document_format_get_cryptainer_suffix` and `WA_FLIGHTBOX_FILE_SUFFIX`. |
| D8 | FMT §11.1 "Committing destination" l.349-350 | A destination without a meaningful commit "gives a commit operation which does nothing, explicitly" | **Rust:** the library implements `CommittingSink` for `Vec<u8>` with an empty commit (`rust/wa_flightbox/src/platform_hooks.rs:110-115`). A caller passing a `Vec` writes no commit of its own, as in the test driver (`bin/wa_flightbox_test_driver.rs:584-590`). | The no-op commit is given by the library, not explicitly by the caller. | **amend doc.** Allow in-memory destinations provided by the library: the risk of D2 in the design (a forgotten commit of a file) does not apply to RAM. **Done 2026-12-22, with the maintainer's agreement:** FMT §11.1 allows a library-provided no-op commit for an in-memory destination. |
| D9 | FMT §11.4 check 2 l.451-452; ENC §12.3 item 2 l.1835-1836; CLI §6 item 2 l.734-735 | "the numbers of random draws are equal"; "`random_call_count` is the same" | **Java test driver:** prints no `random_call_count` (`bindings/java/flightbox-host-tools/.../FlightboxTestDriver.java:55`). The interop check compares `flightbox_output.get("random_call_count") == offloaded_output.get("random_call_count")` (`c/tests/interop/test_flightbox_file_interop.py:211`), which is `None == None` for Java. | The check is not made for the Java build. It passes without checking anything, and the documents do not mention this gap. | **amend doc**, noting the Java exception next to CLI §8 open point 4. Otherwise **fix code**, either in the suite (skip, explicitly, when the field is absent) or by counting in the Java test support. **Done 2026-12-22 (code), the maintainer's decision:** the Java test support counts the random draws. A deterministic creation of the native layer keeps the `random_call_count` of its hooks in the encryptor (test-support builds only), read through the test-support native `randomCallCount` and `FlightboxTestSupport.randomCallCount`, and `FlightboxTestDriver` prints it after `status` and `location`, as the C, Rust and Go drivers do, with and without `--output-flightbox` (0 when no encryptor is created). The suite now fails when a successful `encrypt-cryptainer` gives no count, and checks 1 and 2 compare the counts without condition; no build offering `encrypt-cryptainer` lacks it, the Swift driver offering only `build-info`. CLI §7 and §8 open point 4 are updated. Tests: `deterministic_encryptors_keep_the_random_calls_of_their_creation` (Rust), `FlightboxFileTest.deterministicCreationsCountTheirRandomCalls` and `InstalledHostToolsTest.theDriverCountsTheRandomCalls` (Java, counts pinned to those of the Rust driver). |
| D10 | FMT §11.3 l.421 | "renames `<final>~` to `<final>`, then commits the directory (POSIX systems)" | **Java helper:** `bindings/java/flightbox/src/main/java/org/witnessangel/flightbox/CryptainerFiles.java:383` synchronizes only `if (hasJavaNioFile() && !isWindows())`, so it does not on Android 7 (API 24 and 25). The class javadoc (:134-135) says so. | This is an undocumented exception to a POSIX rule. FMT l.434-436 lists Android 7 for the rename only. | **amend doc.** Add the missing directory commit to the Android 7 clause: without `java.nio.file`, a directory cannot be opened there. **Done 2026-12-22, with the maintainer's agreement:** the Android 7 clause of FMT §11.3 states that the Java helper does not commit the directory there. |
| D11 | FMT §11.1 "Chunks" l.352-354 | "The bytes of the file thus depend on the sequence of calls, not on the internal buffers of a build" | **Go:** `ReadFrom` writes one chunk per read into a block of `PayloadProcessingSliceSize` bytes (`go/internal/core/cryptainer_encryptor.go:241-257`). **Java:** `encryptAll(InputStream)` writes one chunk per 64 KiB window read (`CryptainerEncryptor.java:354-370`). | Calls that consume a stream are documented in the code as a sequence of chunk calls. Their bytes depend on the read sizes, and for Java on an internal buffer, which the doc does not mention. | **amend doc.** Say that stream-consuming calls (Go `ReadFrom`, Java `encryptAll`) are sequences of chunk calls of their read sizes: one call per read is the intended behaviour. **Done 2026-12-22, with the maintainer's agreement:** FMT §11.1 "Chunks" says so. |

### Stale statements (no behaviour at stake)

| id | document § | doc statement (short quote) | code that makes it stale | resolution |
|---|---|---|---|---|
| S1 | FMT status line, l.3-6 | Section 11 "was written 2026-12-21 … before these writers: until they are implemented, wacryptolib is the only writer" | All writers exist: `c/src/core/wa_cryptainer_encryptor.c:278`, `rust/wa_flightbox/src/core/cryptainer_encryptor.rs:377`, `go/flightbox/encryptor.go:192`, `bindings/native_rust_ffi/include/wa_flightbox_ffi.h:195` | **amend doc** with the implementation date **Done 2026-12-22.** |
| S2 | CLI status line, l.5-7 | Flightbox output "specified on 2026-12-21 … before the tools implement it" | All five CLIs implement `--format flightbox`, and the C, Rust, Go and Java drivers implement `--output-flightbox` | **amend doc** **Done 2026-12-22.** |
| S3 | CLI §7 l.763 | "Directory flush after the commit: Java and Swift have none" | For flightbox files both flush: Java `FlightboxEncryptFileCli.java:1047-1049`, Swift `EncryptFileCommand.swift:500` | **amend doc**: add "for the cryptainer formats; both flush it for flightbox files", as on l.761-762 **Done 2026-12-22.** |
| S4 | ENC §10.5 l.1477-1478; §10.7 table, row "Flightbox file destination", Java cell (l.1549) | Java `FlightboxFileOutput` "ready-made over a `FileChannel`" | `FlightboxFileOutput.of(FileOutputStream)` also exists (`bindings/java/flightbox/.../FlightboxFileOutput.java:66`), as D2 and task 8.1 ask | **amend doc**: add "or a `FileOutputStream`" **Done 2026-12-22.** |
| S5 | CLI §4.4 l.566 (and the `build-info` row of §7) | `implementation`: "C prints none" | The C driver prints `{"implementation":"c",…}` (`c/src/core/wa_build_information.c:29-31`, printed by `c/tools/wa_flightbox_test_driver.c:796-812`) | **amend doc**. This came from `unify-flightbox-encryptor-apis`, but it sits in a group 1 section **Done 2026-12-22.** |
| S6 | CLI §7 l.750 | "As of 2026-12-21." | Rows were added afterwards (flightbox rows of 3f1b412, 40d4739 and c9f2603) | **amend doc** with the date of the review **Done 2026-12-22.** |

Outside the group 1 documents, for the record:

- `go/README.md:108-109` says `finished.CryptainerSuffix()` gives ".crypt.json" or ".crypt.cbor", but it gives `.flightbox` for a flightbox file (`go/flightbox/encryptor.go:326-331`). Fixed on 2026-12-22.
- (Checked and dropped: design.md D5 gives the size of `{"tag": <16 bytes>}`, 22 bytes, which agrees with the growth of 21 bytes from the null of 1 byte in FMT §11.1 and the code.)

## Statements checked and found consistent

**FMT §5.1 and §11.1 (library writers):**

- **Head and tail writes, and the commits:**
  - label and head written, then a single commit at creation, in C (`wa_cryptainer_encryptor.c:106-111`), Rust (`cryptainer_encryptor.rs:414-418`) and Go (`core/cryptainer_encryptor.go:178`);
  - tail written, then a single commit at finalization (C :139-145, Rust :331-334, Go :286);
  - no other commit.
- **Chunks:**
  - shortest header written first, and no chunk for an empty output (C `wa_flightbox_file_framing.c:21-49`, Rust `flightbox_file_framing.rs:30-55`, Go `flightbox_file_framing.go:76-98`);
  - output length computed through the layers before encrypting (C `wa_cryptainer_encryptor.c:116-136`, Rust `payload_encryption_pipeline.rs:190-235`);
  - written length checked in release builds (C `framing.c:166-196`, Rust `flightbox_file_framing.rs:79-90`, Go `chunkContentOutput`).
- **Document sizes:** 16 MiB limit with `INVALID_PROFILE`, the tail being the head plus 1 byte plus 21 bytes per AEAD layer (C :103-105, Rust :407-411, Go :162-171).
- **Document format:**
  - an explicit Extended JSON is refused with `INVALID_ARGUMENT` in C (:260-276), Rust (:137-146) and TypeScript (`api.ts:156-157`);
  - a build without WA-CBOR gives `UNSUPPORTED_FEATURE` before any draw (C :293-296, Rust :384-386).
- **C sink:** a NULL `write` or `commit` callback gives `INVALID_ARGUMENT` (C :293-294).
- **Equivalence with the offloaded layout:** the offloaded marker is set, and the cryptainer base is generated as for an offloaded encryptor (C :177-178 and :193, Rust :214-217).
- **Failures:**
  - failed state and `WRONG_STATE` (C :315-319 and :345-349, Rust :232-234 and :315-317, Go `encryptor.go:273`);
  - a failed commit is treated as a failed write (C `framing.c:117-127`);
  - `destroy`, drop and `Close` write no tail (C :409, Rust :98-99, Go `encryptor.go:324`).

**FMT §11.2 (bindings):**

- The FFI and the WebAssembly module use an in-memory queue whose commit does nothing, and return the head separately (`binding_core/encryptor.rs:73-77` and :378-387, `wa_flightbox_wasm/src/encryptor.rs:10-13`).
- Java and Swift commit the head before returning, and the tail at finalization (`CryptainerEncryptor.java:228-235` and :405-413; `CryptainerEncryptor.swift:261`, :351-355 and :457-480).
- The Web Streams adapter documents that it commits nothing (`web_streams.ts:47-51`).

**FMT §11.3, file helpers (Go, Node.js, Java, Swift):**

- `<final>` and `~` are refused early, and `~` is created exclusively, at the first write.
- The file is synced after the head and after the tail.
- The directory is committed, and `~` is deleted on any failure.
- Code: Go `files.go:243-283` and `flightbox_file_output.go:57-70`; Node `node_files.ts:240-247` and :314-369; Java `CryptainerFiles.java:241-285`; Swift `CryptainerFiles.swift:198-233` and :343-394.

**FMT §11.4:**

- The interop tests of checks 1 to 5 exist (`c/tests/interop/test_flightbox_file_interop.py:161, 183, 265, 294, 307, 335, 359, 382`).
- 21 flightbox golden cases are in `bindings/golden_parity_cases/cases.json`.

**ENC §7.3, §9.2, §10.2 to §10.6:**

- The port profiles match the code: the C sink, the Rust `CommittingSink` in the `no_std` core, the Go `io.Writer` with `Sync()`, TypeScript `flightboxFileHead` and `remainingFileBytes`, Java `FlightboxFileOutput`, and Swift `FileHandle` or closures.
- No "only CPython" statement remains.
- The C and Rust libraries leave the naming to their host tools.
- The Rust core has no normalization dependency (`wa_flightbox_host_tools/Cargo.toml:36` only).

**ENC §10.7 (cross-language API table):**

- Names found as written:
  - C `wa_cryptainer_encryptor_create_flightbox_file`, `wa_flightbox_file_sink_t`, `wa_cryptainer_encryptor_is_flightbox_file`, and `WA_FLIGHTBOX_FILE_SUFFIX` / `WA_TEMPORARY_FILE_SUFFIX`;
  - Rust `create_flightbox_file`, `is_flightbox_file()`, and `FLIGHTBOX_FILE_SUFFIX` / `TEMPORARY_FILE_SUFFIX`;
  - Go `NewFlightboxFileEncryptor`, `IsFlightboxFile`, `FlightboxFileSuffix` / `TemporaryFileSuffix`, `CryptainerLayout` with `InlineLayout`, `OffloadedLayout` and `FlightboxFileLayout`, and `FlightboxFileName`;
  - TypeScript `createFlightboxFile`, `isFlightboxFile`, `layout: "flightboxFile"`, `flightboxFileName` and the constants;
  - Java `createFlightboxFile`, `isFlightboxFile()`, `CryptainerLayout.FLIGHTBOX_FILE`, `CryptainerFiles.flightboxFileName` and the constants;
  - Swift `init(flightboxFile:)`, `isFlightboxFile`, `.flightboxFile`, `flightboxFileName`, `flightboxFileSuffix` and `temporaryFileSuffix`.
- `.flightbox` is stripped in any letter case by the basename helpers.
- A flightbox encryptor reports WA-CBOR and `isOffloaded` true everywhere.
- The names of `unify-flightbox-encryptor-apis` recorded in design.md ("Names extended") are those the table uses.

**ENC rule 29 and §12.3:** the code matches rule 29, apart from D2 and the step order of D5. §12.3 matches FMT §11.4.

**CLI §1.1 and §2.5:**

- The tool table matches the code: the Swift driver is restricted to `build-info` (`TestDriver.swift:29`).
- Only the last path component is converted to NFC, in the C, Rust, Go, Java and Swift CLIs (C `wa_tool_common.c:652-796`, Rust `lib.rs:286-302`, Go `main.go:656`, Java `:1083`, Swift `HostTools.swift:69-82`).

**CLI §3.1 to §3.3:**

- `--format flightbox` is accepted in any letter case.
- The error "Error: unknown format <value> (json, cbor or flightbox)" (C :118, Rust :154, Go :153-159, Java :170-176, Swift `EncryptFileArguments.swift:96-103`).
- The usage line "Formats of this build: …" (C :75-78, Rust :68-75, Go :98-100, Java :118, Swift :56).
- The error "this build does not support the flightbox format" (C :649-655, Rust :868-877).
- `.flightbox` is stripped for every format (C `wa_tool_common.c:584-606`, Rust `lib.rs:250-275`).
- The temporary file has the `~` name.

**CLI §3.4 and §3.5:**

- Inputs are checked before existence, final file then `~`, in every tool.
- The file is created at the first write. With `--force`, a leftover `~` is removed without following links, then the file is created exclusively.
- Each commit is a flush plus `fsync`.
- A close failure gives "Error: cannot write <temporary file>".
- `~` is deleted on failure, and a failure of the directory flush keeps the file.

**CLI §3.6 to §3.8:**

- The messages "already exists (use --force to overwrite it)", "cannot rename <temporary file> to <path>", "cannot replace <path>" and "(read-only file)" (Windows: C, Go, Rust, Java).
- With `--force`, the rename replaces the file, and `.tmp-NNN` and `.old-NNN` names are not used.
- `--bundle` has no effect, and `<flightbox>.payload` is neither checked nor deleted.
- stdout holds the flightbox path alone.

**CLI §4.4 to §4.6:**

- `document_formats` never lists `flightbox`.
- `--output-flightbox` excludes `--output-cryptainer` and `--output-payload`, and accepts `--format cbor` only.
- A build without WA-CBOR gives "this build does not support the cbor format".
- The file is written directly, through an in-memory destination whose commits do nothing, and only on `WA_STATUS_OK`.
- Code: C `wa_flightbox_test_driver.c:644-668` and :758-775; Rust :494-513 and :582-628; Go `wa_flightbox_test_driver/main.go:569-591` and :688-700; Java `FlightboxTestDriver.java:287-316`.
- Java batch mode goes through the same parser.

**CLI §6:** the flightbox items 1 to 5 match the suite, apart from D9.
