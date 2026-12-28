# Flightbox command-line tools: specification

Status: draft of the command-line protocol shared by the host tools of the flightbox ports, written 2026-12-20. It is
taken from the C tools, which are the reference, and from the tools of the other ports. The differences between ports are
listed in section 7 (informative) and the open decisions in section 8. The flightbox file output (`--format
flightbox`, `--output-flightbox`) was specified on 2026-12-21 by the OpenSpec change `generalize-flightbox-file-format`,
and implemented by the C, Rust, Go, Java and Swift tools (reviewed against them on 2026-12-22).

Every port that has a native or WebAssembly build for a host computer ships two command-line tools:

- **`wa_flightbox_encrypt_file_cli`** encrypts a file into a cryptainer, with a device profile and the operating
  system's randomness (section 3);
- **`wa_flightbox_test_driver`** runs one function of the port per call, on hex arguments, and prints the result as
  JSON. It exists so that the pytest interoperability suite can drive every port the same way (section 4).

These are host tools, for development, tests and the operators of a test bench. They are not the Python `flightbox`
CLI of wacryptolib, which encrypts with a cryptoconf and a keystore pool and also decrypts. `wa_flightbox_encrypt_file_cli`
only follows its output naming (section 3.3).

What these tools encrypt, and the bytes they produce, are defined elsewhere:

- the cryptainer: the flightbox encryptor specification
  (`docs/flightbox_specifications/flightbox_encryptor_specification.md`, referred to below as "the encryptor
  specification");
- the device profile: the flightbox device profile specification
  (`docs/flightbox_specifications/flightbox_device_profile_specification.md`, referred to below as "the device profile
  specification");
- WA-CBOR documents, metadata included: `docs/specifications/wa_cbor_document_format.md`.

The key words MUST, SHOULD and MAY are used in the RFC 2119 sense.

Sources of truth (in this repository):

| Topic | File |
|---|---|
| C tools (reference) | `ports/reimplementations/c-language/tools/` (`wa_flightbox_encrypt_file_cli.c`, `wa_flightbox_test_driver.c`, `wa_tool_common.c`) |
| C status names and descriptions | `ports/reimplementations/c-language/src/core/wa_status_codes.c`, `tools/wa_tool_common.c` (`wa_tool_get_status_name`) |
| C deterministic platform of the test driver | `ports/reimplementations/c-language/tests/unit/wa_test_support.c` |
| Rust tools (also built for `wasm32-wasip1`) | `ports/reimplementations/rust/wa_flightbox_host_tools/` |
| Go tools | `ports/reimplementations/go/cmd/wa_flightbox_encrypt_file_cli/`, `cmd/wa_flightbox_test_driver/`, `internal/hosttools/` |
| Java tools (over the native Rust library) | `ports/bindings/java/flightbox-host-tools/` |
| Swift tools (over the native Rust library, macOS and Linux) | `ports/bindings/swift/host_tools/` (`Sources/FlightboxHostTools/`) |
| Flightbox files (`--format flightbox`, `--output-flightbox`) | `docs/specifications/flightbox_file_format.md`, sections 5.1 and 11; OpenSpec change `generalize-flightbox-file-format` |
| Node.js launchers of the `wasm32-wasip1` Rust tools | `ports/bindings/typescript/interop/` (`wasi_launcher.mjs`, `*.mjs`) |
| Interoperability suite | `ports/reimplementations/c-language/tests/interop/` (`c_flightbox_interop_support.py`, `test_c_flightbox_cli_files.py`, `test_c_flightbox_rejections.py`) |
| Requirements of each port | `openspec/specs/c-flightbox-encryptor/spec.md` ("Host command-line tool"), `openspec/specs/rust-flightbox-encryptor/spec.md` and `openspec/specs/go-flightbox-encryptor/spec.md` ("Host command-line tools"), the Java spec of the change `add-java-swift-flightbox-bindings` ("Java host tools in the interop suite"), the Swift spec of the change `add-swift-flightbox-cli` ("Swift file encryption tool" and the following requirements) |

---

## 1. Overview

### 1.1 Ports and tools

| Port | `wa_flightbox_encrypt_file_cli` | `wa_flightbox_test_driver` |
|---|---|---|
| C (Mbed TLS or wolfCrypt backend) | yes | full |
| Rust (RustCrypto or wolfCrypt backend) | yes | full |
| Rust, `wasm32-wasip1` build run by Node.js | yes (through `.mjs` launchers) | full (through `.mjs` launchers) |
| Go | yes | full |
| Java (JNI binding over the Rust library) | yes | restricted, with batch mode |
| TypeScript (WebAssembly binding) | none of its own: the `wasm32-wasip1` Rust build above stands for it | none of its own |
| Swift (C ABI binding over the Rust library; macOS and Linux) | yes | restricted to `build-info` |
| MicroPython | none | none |

A **full** test driver offers every subcommand of section 4.3. A **restricted** test driver offers a subset, which it
lists in the `subcommands` field of `build-info` (section 4.4). A binding whose language layer has no access to the
primitives of the library MAY offer a restricted driver; a reimplementation SHOULD offer a full one.

A new port that has host builds SHOULD ship both tools, so that the interoperability suite (section 6) runs against it
without changes.

### 1.2 Conformance

A conforming tool:

- accepts the arguments of this specification, and refuses others as usage errors;
- writes the same files, with the same names, under the same rules;
- prints the same lines on stdout, and on stderr error lines of the same form (section 2.4);
- exits with the same codes (section 2.2).

The exact text of the usage message is informative. Words of error messages other than those this specification quotes
MAY differ, but implementations SHOULD print the C messages, which the interop suite matches by substring.

---

## 2. Common conventions

### 2.1 Arguments

- Arguments are text. On Windows, a tool MUST read its command line in UTF-16 (the wide-character command line) and
  convert it to UTF-8, so that every file name is reachable; the ANSI code page of `main()`'s arguments cannot name
  every file. On POSIX systems, C takes arguments as given; Rust, Go and Swift require them in UTF-8 on every
  system, and the JVM decodes them with the locale (section 7).
- An argument that cannot be converted (an unpaired surrogate on Windows, or invalid UTF-8 where the language requires
  Unicode arguments) MUST be refused before anything else is done, rather than silently changed. Which exit code this
  gives is an open point (section 8). Under Node.js (WASI), such characters arrive already replaced by U+FFFD, and
  in Java on Windows by the ANSI conversion of the command line (most likely `?` or a best-fit character), so the
  tools cannot see them.
- Wildcards are never expanded by the tools.
- `-` alone names stdin wherever a file is read, where this specification allows it.

### 2.2 Exit codes

| Code | Meaning |
|---|---|
| 0 | success; for the test driver, the subcommand ran, whatever its status; `--help` of the encryption tool |
| 1 | failure: invalid input files, encryption failure, file system failure; for the test driver, a failure of the driver itself (section 4.2) |
| 2 | usage error: unknown option, missing or invalid argument value, wrong argument count |

No other exit code is part of the protocol. A crash of the runtime is a bug of the tool, not a protocol outcome, and
its exit code depends on the port and the build (section 7, "Crashes").

### 2.3 Streams

- stdout carries the results only: output paths (section 3.8) or one JSON object (section 4.2). It is written in UTF-8.
- stderr carries the usage text and the error and warning lines. It is written in UTF-8.
- Lines end with LF; CRLF is tolerated on Windows, where the C runtime and the JVM print it. Readers MUST accept both.
- On a usage error, a tool prints an `Error: ...` line, when it has one, then the usage text, both on stderr.
- `-h` or `--help` of `wa_flightbox_encrypt_file_cli` prints the usage text on stdout. The test driver has no help
  option: `--help` is an unknown subcommand there (usage on stderr, exit 2).

### 2.4 Status names and error lines

The library errors of every port map to the status names of the C library, which are those of "Error categories" in
the encryptor specification (section 5.5):

```
WA_STATUS_OK  WA_STATUS_INVALID_ARGUMENT  WA_STATUS_UNSUPPORTED_FORMAT  WA_STATUS_DECODING_ERROR
WA_STATUS_INVALID_PROFILE  WA_STATUS_UNSUPPORTED_TYPE  WA_STATUS_UNSUPPORTED_FEATURE
WA_STATUS_UNSUPPORTED_SIGNATURE  WA_STATUS_UNSUPPORTED_ALGORITHM  WA_STATUS_MISSING_PUBLIC_KEY
WA_STATUS_KEY_CONSTRAINT_VIOLATION  WA_STATUS_NESTING_TOO_DEEP  WA_STATUS_OUT_OF_MEMORY
WA_STATUS_RANDOMNESS_FAILURE  WA_STATUS_CRYPTO_BACKEND_FAILURE  WA_STATUS_SINK_WRITE_FAILURE
WA_STATUS_WRONG_STATE  WA_STATUS_INTERNAL_ERROR
```

An error that is not a library error but must be reported with a status (a failure of the language runtime) is
reported as `WA_STATUS_INTERNAL_ERROR`.

A **status error line** of `wa_flightbox_encrypt_file_cli` has this form, on a single line:

```
Error: <context>: <description> [<status name>]
Error: <context>: <description> [<status name>] at <location>
```

- `<context>` is one of the contexts of section 3.8, and contains no `:`;
- `<description>` is the description of the status. Implementations SHOULD use the text of
  `wa_status_get_description()` in `wa_status_codes.c`;
- ` at <location>` is present when the library reports the location of the faulty item (profile loading, in every
  port), and the location contains no white space: in every port, each byte of a map key other than printable ASCII,
  and the space, `.`, `[`, `]` and backslash characters, is written as `\xNN` (two uppercase hexadecimal digits). C
  truncates it to 255 bytes.

The interop suite parses these lines with
`^Error: (?P<context>[^:]+): .+ \[(?P<status>WA_STATUS_[A-Z_]+)\](?: at (?P<location>\S+))?$`.

The other error lines start with `Error: ` and are listed in section 3.8. Warning lines start with `Warning: ` and do
not change the exit code.

### 2.5 Names of created files

So that a name typed on one system gives the same bytes on every system (macOS input methods and some file managers
type decomposed characters, most others precomposed ones), a tool MUST convert the strings that become the names of
new files to Unicode Normalization Form C (NFC), and only those:

- **what is converted**: the last path component of the output basename, whether it comes from `-o` or from
  `INPUT_FILE` (section 3.3). The conversion comes first, before any suffix handling, so that a combining mark is never
  separated from its base character;
- **what is used as given**: every path that names an existing file or directory (`INPUT_FILE`, `PROFILE`, `-m`
  files, driver arguments), and the directory part of the output basename, so that an existing directory with a
  decomposed (NFD) name stays reachable on file systems that compare names byte for byte. The directory part is what
  comes before the last `/`, or before the last `/` or `\` on Windows;
- **names that are not valid Unicode** (bytes that are not valid UTF-8 on POSIX systems, unpaired surrogates in the
  languages whose strings can hold them) are used as given, whole: a tool MUST NOT normalize part of such a name, nor
  fail because of it;
- **NFKC is not used**: compatibility characters such as `ﬁ` or `²` are kept in names. Passphrases, which
  these tools do not take, are the strings normalized with NFKC in wacryptolib.

For example, `-o Cafe\u0301.CRYPT` (with `e` followed by the combining acute accent U+0301) and `-o Café.CRYPT` (with
the single code point U+00E9) both give `Café.crypt.json` with U+00E9, in every port. The conversion concerns file
names only: no string written inside a cryptainer (metadata included) is converted.

The core libraries (C and Rust), which also target microcontrollers, use the names they are given and contain no
normalization tables; their host tools convert names with the normalizer of the platform (C: `NormalizeString` on
Windows, CoreFoundation on Apple systems, utf8proc elsewhere; Rust: the `unicode-normalization` crate; Go:
`golang.org/x/text/unicode/norm`; Java: `java.text.Normalizer`; Swift: `precomposedStringWithCanonicalMapping`).
Their results are the same for every character assigned in the Unicode versions of these normalizers, by the Unicode
normalization stability policy.

---

## 3. `wa_flightbox_encrypt_file_cli`

### 3.1 Synopsis

```
wa_flightbox_encrypt_file_cli -p PROFILE [options] INPUT_FILE
```

`INPUT_FILE` (or `-` for stdin) is encrypted into a cryptainer, with the device profile `PROFILE`, the randomness of
the operating system and the system clock.

| Option | Value | Default | Meaning |
|---|---|---|---|
| `-p`, `--profile` | file, or `-` | required | device profile, a WA-CBOR document (device profile specification) |
| `-o`, `--output-basename` | name | `INPUT_FILE` | basename of the output files (section 3.3); required when `INPUT_FILE` is `-` |
| `-m`, `--metadata` | file, or `-` | none | cryptainer metadata, a WA-CBOR document holding a map (encryptor specification, section 5.4) |
| `--format` | `json`, `cbor` or `flightbox`, in any letter case | `json` when the build has Extended JSON, else `cbor` | document format of the cryptainer, also used as the key ciphertext format `F` of its layers; `flightbox` writes a flightbox file, whose documents are WA-CBOR (`docs/specifications/flightbox_file_format.md`) |
| `--bundle` | | off | embed the payload ciphertext in the cryptainer, instead of offloading it into `<cryptainer file>.payload`; no effect with `--format flightbox` (section 3.7) |
| `--chunk-size` | decimal number of bytes, 1 to 1073741824 (1 GiB) | 1048576 | bytes read from the input and given to the encryptor at a time |
| `--force` | | off | replace existing output files, once the new ones are complete (section 3.6) |
| `-h`, `--help` | | | print the usage on stdout and exit 0 |

The usage text ends with a line `Formats of this build: json cbor flightbox` listing the formats of the build. A build
has the `flightbox` format exactly when it has the `cbor` one: `flightbox` is not a document format, and `build-info`
does not list it (section 4.4).

### 3.2 Argument parsing

Arguments are read from left to right:

1. `-h` or `--help` stops the parsing: the usage is printed on stdout and the tool exits with 0, even if later
   arguments are invalid. An invalid argument before it gives a usage error instead.
2. An option that takes a value takes the next argument as its value, whatever it is (even if it starts with `-`). An
   option given again replaces its earlier value. The value of `--chunk-size` and of `--format` is checked where it
   appears, against the rules below: an invalid value is a usage error even if a later occurrence of the option
   replaces it, and the first error from the left is the one reported. `--option=value`, grouped short options
   (`-pf`) and the `--` end-of-options marker are not supported.
3. Any other argument that starts with `-` and is not `-` alone is an unknown option.
4. The first remaining argument is `INPUT_FILE`; a second one is an unexpected argument.

Then, once every argument is read (the last two rules excepted, checked in step 2):

- `INPUT_FILE` and `-p` are required;
- at most one of `INPUT_FILE`, `PROFILE` and `METADATA` may be `-`;
- `-o` is required when `INPUT_FILE` is `-`;
- `--chunk-size` MUST be made of ASCII digits only (leading zeros allowed, `007` is 7): a sign, white space, a hex
  prefix, an empty value, zero, and values above 1 GiB (also beyond 64 bits) are refused;
- `--format` MUST be `json`, `cbor` or `flightbox`.

Each violation is a usage error (exit 2), with one of these lines before the usage:

```
Error: option <option> needs a value
Error: unknown format <value> (json, cbor or flightbox)
Error: invalid chunk size <value>
Error: unknown option <argument>
Error: unexpected argument <argument>
Error: an input file and a profile (-p) are required
Error: stdin ('-') can only be one of the input file, the profile and the metadata
Error: an output basename (-o) is required when the input is stdin
```

A format that the build does not have is not a usage error: it gives
`Error: this build does not support the <json|cbor|flightbox> format` and exit 1, before anything is read (for
`flightbox`: `Error: this build does not support the flightbox format`, in builds without WA-CBOR).

### 3.3 Output names

The output names follow those of `flightbox encrypt` (OpenSpec capability `cryptainer-file-naming`):

1. The basename is the `-o` value, or else `INPUT_FILE`. Its last path component is converted to Unicode NFC
   (section 2.5); a basename that is not valid Unicode is used as given.
2. After this conversion, a trailing `.crypt.json`, `.crypt.cbor`, `.crypt` or `.flightbox`, in any letter case, is
   removed, once, whatever the format. Only ASCII letters are folded.
3. If nothing is left, or what is left ends with `/` or `\`, the tool fails with `Error: invalid output basename`
   (exit 1). On Windows, it fails the same way when the file name of what is left (what follows its last `/` or `\`)
   holds `:`, wherever it is: on NTFS, `name:stream` opens the alternate data stream `stream` of the file `name`,
   creating that file empty if needed, and directory listings, storages and most copies ignore streams; `C:clip`
   names a file in the current directory of drive `C:`. So `-o ab:c`, `-o rec_20:43`, `-o C:clip` and an
   `INPUT_FILE` named `data.bin:stream` without `-o` are refused, while `-o C:\records\clip` and
   `-o \\?\C:\records\clip` are accepted, a colon in the directory part being left to the system. On other systems,
   `:` is an ordinary character of file names.
4. The **cryptainer file** is what is left followed by the lowercase suffix of the format: `.crypt.json`,
   `.crypt.cbor`, or `.flightbox` for the flightbox file.
5. The **payload file** is the cryptainer file followed by `.payload`. It is written unless `--bundle` is given, but
   its name is used in both cases (sections 3.5 and 3.7). With `--format flightbox`, there is no payload file, and its
   name is not used.
6. With `--format flightbox`, the **temporary file** is the flightbox file followed by `~`. The file is written under
   this name, then renamed (section 3.6).

Examples: `recording.bin` with `cbor` gives `recording.bin.crypt.cbor` and `recording.bin.crypt.cbor.payload`;
`-o Clip.CRYPT` with `cbor` gives `Clip.crypt.cbor`; `-o clip.crypt.json` with `cbor` gives `clip.crypt.cbor`;
`recording.bin` with `flightbox` gives `recording.bin.flightbox`, written as `recording.bin.flightbox~`;
`-o Clip.FLIGHTBOX` with `flightbox` gives `Clip.flightbox`; `-o clip.flightbox` with `cbor` gives `clip.crypt.cbor`;
`-o Cafe\u0301.CRYPT` (NFD) with `cbor` gives `Café.crypt.cbor` in NFC.

Apart from these rules, the basename is kept as typed, and its directory part is used as given. Paths are relative to
the current directory. `INPUT_FILE` itself is opened under its exact name, even when the output name derived from it
is converted.

### 3.4 Order of operations

A tool MUST run the checks of steps 1 to 6 before it reads the payload, and MUST NOT leave a file it created behind
when it fails. The read-only check of section 3.6 (Windows) only happens at the commit, after the encryption; moving it
before step 7 is allowed. A tool runs these steps in order, and stops at the first failure:

1. Read the arguments (sections 2.1 and 3.2), and check that the build has the requested format.
2. Build the output names (section 3.3).
3. Refuse an output that is one of the input files (section 3.5), the cryptainer file first, then the payload file.
4. Without `--force`, refuse existing outputs (section 3.5), the cryptainer file first, then the payload file.
5. Read the whole profile and load it. A loading failure gives the status error line of the context
   `invalid device profile`, with the location of the faulty item when there is one (a failure of the whole
   document, such as a root that is not a map, has none).
6. Read the whole metadata file, if any, and decode it as WA-CBOR. A decoding failure gives the context
   `invalid metadata`. A decoded document that is not valid metadata (not a map, too deep) is refused by the encryptor
   at the next step.
7. Open the input file, and create the encryptor (context `cryptainer creation failed`).
8. Unless `--bundle` is given, create the temporary file of the payload output (section 3.6, step 1), with or
   without `--force`. An implementation MAY create it before the encryptor (C does), as long as it deletes it on
   failure.
9. Read the input in chunks of `--chunk-size` bytes until its end, giving each non-empty chunk to the encryptor
   (context `payload encryption failed`). An empty input gives no chunk. A read error gives
   `Error: cannot read the input file <path>`.
10. Finalize the encryptor (context `finalization failed`).
11. Flush the payload output to its storage device and close it.
12. Create the temporary file of the cryptainer output (section 3.6, step 1), with or without `--force`, write the
    cryptainer into it (context `cryptainer writing failed`), flush it to its storage device and close it. A write, flush or close failure of the cryptainer output is reported with
    `WA_STATUS_SINK_WRITE_FAILURE` when the encryptor itself reported no error.
13. Commit the outputs (section 3.6).
14. Print the output paths (section 3.8) and exit with 0.

The payload file is always written, and committed, before the cryptainer file, so that a cryptainer never refers to a
missing payload file.

**Interrupted runs.** A tool installs no signal handler. An interrupted run (Ctrl-C, `SIGTERM`, a kill, a power loss)
is not a failure in the sense of the first sentence of this section: it cannot clean up. It never leaves a partially
written file at the path of the cryptainer file, the payload file or the flightbox file, since a file only gets there
by a rename (or a hard link) of a complete file, flushed to its storage device. It can leave:

- `<final path>.tmp-NNN` files (`NNN` being three digits), next to the outputs: new outputs, complete or partial,
  which were not committed and can be deleted. After an interrupted `link()` then `unlink()`, such a name can also be
  a second name of a complete output, and deleting it is harmless too;
- with `--force`, a `<payload file>.old-NNN` file: the previous payload file, to be renamed back to the payload file
  when that path is empty, else to be deleted;
- with `--format flightbox`, `<flightbox file>~`: an unfinished recording, which wacryptolib lists and can still
  decrypt (section 3.5).

The commit (section 3.6, step 4) has a window of a few system calls between its two renames, in which an interruption
leaves the new payload file at its final path without its cryptainer file (still at its `.tmp-NNN` name), or, with
`--force`, next to the previous cryptainer file. With `--force`, an interruption just before the rename of the payload
file can also leave the previous cryptainer file with its payload file at `.old-NNN`.

**With `--format flightbox`**, the library writes the file as it encrypts (`docs/specifications/flightbox_file_format.md`,
section 11), and the steps become:

1. to 6. As above, with the flightbox file and the temporary file as outputs: step 3 checks the flightbox file, then
   the temporary file; step 4 refuses an existing flightbox file, then an existing temporary file.
7. Open the input file, and create the encryptor (context `cryptainer creation failed`). The creation writes the label
   and the head, then asks for a commit. The temporary file is only created by this first write: with `--force`, a
   leftover temporary file is deleted (a symbolic link is removed, not followed), then the temporary file is created
   exclusively, as without `--force`. So a creation which fails its checks neither creates nor deletes any file. Each commit
   asked by the library is a flush of the file to its storage device; a failure to create, write or flush the file is
   reported by the library as `WA_STATUS_SINK_WRITE_FAILURE`, in the context of the step.
8. Read the input in chunks of `--chunk-size` bytes until its end, giving each non-empty chunk to the encryptor
   (context `payload encryption failed`), which writes at most one chunk of the file per call.
9. Finalize the encryptor (context `finalization failed`), which writes the last chunk and the tail, then asks for a
   commit.
10. Close the temporary file. A failure gives `Error: cannot write <temporary file>`.
11. Rename the temporary file to the flightbox file (section 3.6).
12. Flush the directory of the flightbox file (POSIX systems, section 3.6, step 7).
13. Print the path of the flightbox file (section 3.8) and exit with 0.

On any failure from step 7 on, the temporary file, when it was created, is closed and deleted, and an existing
flightbox file is left as it was. A failure of step 12 comes after the rename, and keeps the flightbox file. The tool
keeps no recovery copy: Python's `flightbox` CLI is the tool that keeps and reads unfinished recordings.

### 3.5 Existing outputs and inputs

**Outputs being inputs.** An output path (the cryptainer file, or the payload file even with `--bundle`) that names
the same file as `INPUT_FILE`, `PROFILE` or `METADATA` (when they are not `-`) MUST be refused, with or without
`--force`, whatever the spelling of the paths (`./`, absolute or relative, symbolic links, hard links). "Same file"
means the same device and inode on POSIX systems, the same volume serial number and file index on Windows. Only an
existing output can be such a file. The error is:

```
Error: the output file <path> is the <input file|profile|metadata file>
```

**Existing outputs.** Without `--force`, a tool MUST refuse to run when the cryptainer file or the payload file exists
(any kind of file, directories included, readable or not), even with `--bundle` (section 3.7):

```
Error: <path> already exists (use --force to overwrite it)
```

Both refusals happen before anything is read or encrypted. The outputs are written to temporary files, renamed
without replacing a file at the end (section 3.6, step 4), so an output that appears during the run is kept, and the
run fails at that rename with the line above.

Existence is that of the target of a symbolic link, every port following links: a link to nothing is not an existing
output, so the run reads and encrypts, then the rename, which sees the link itself, refuses it with the line above. With `--force
--bundle`, such a link at the payload path is neither moved aside nor deleted.

**Flightbox outputs.** With `--format flightbox`, the outputs are the flightbox file and its temporary file: both are
checked against the input files, and, without `--force`, both are refused when they exist, with the message above.
Unlike the other outputs, their existence is that of the directory entry, links not being followed: a symbolic link,
even to nothing, is an existing flightbox output, refused before anything is read. An
existing temporary file is the leftover of an unfinished recording, which wacryptolib lists and can still decrypt; it
is only deleted with `--force`. The temporary file is created exclusively, with or without `--force`.

### 3.6 Temporary files and replacement (`--force`)

The outputs are always written to temporary files, then renamed to their final paths, so that no partial output is
ever found at a final path (section 3.4, "Interrupted runs"). Without `--force`, steps 1, 4, 5 and 7 below apply,
nothing being moved aside and no rename replacing a file; steps 2, 3 and 6 do not. With `--force`, a failure before or
during the commit (steps 1 to 5 below) MUST leave the existing outputs as they were, and a cryptainer MUST never end up
next to the payload file of another cryptainer. A failure of step 7 comes after the commit, and leaves the new outputs
in place.

1. **Temporary files**, with or without `--force`. Each output is written to a new file next to its final path, named
   `<final path>.tmp-NNN`, `NNN` being the first number from `000` to `999` for which an exclusive creation succeeds.
   The search goes on only when a creation fails because the name exists, whatever it names (a symbolic link to
   nothing included, which is neither followed nor replaced), and stops at any other failure (an unwritable
   directory). The tools never reclaim these names, so the error is followed by a hint:

   ```
   Error: cannot create <path> (temporary file)
     the <path>.tmp-NNN files left by interrupted runs can be deleted
   ```

   Such files are left by interrupted runs (Ctrl-C, a power loss), and by the failures of steps 5 and 6, whose messages name
   them: a `.tmp-NNN` file is then a new output that was not committed, and a `.old-NNN` file a previous payload
   file, to be renamed back to the payload file after a failure of step 5, or deleted after the warning of step 6.
2. **Permissions** (POSIX systems). A temporary file that replaces an existing regular file gets exactly the
   permission bits of that file (not its owner), so that a private recording does not become readable by others. Any
   other output is created with the permissions `0644`, narrowed by the umask. A symbolic link at an output path is
   not followed: the commit replaces the link itself by a regular file, which gets these default permissions, not
   those of the link's target, and the target is left as it was.
3. **Read-only files** (Windows). Before moving anything, a tool refuses to replace a cryptainer file or a payload file
   that has the read-only attribute: `Error: cannot replace <path> (read-only file)`.
4. **Commit**, once both outputs are complete, flushed and closed:
   1. with `--force`, the existing payload file, if any, is moved aside to `<payload file>.old-NNN` (the name being
      reserved first by an empty file created exclusively); a failure gives `Error: cannot replace <payload file>`;
   2. the temporary payload file, if any, is renamed to the payload file;
   3. the temporary cryptainer file is renamed to the cryptainer file.

   With `--force`, a rename replaces an existing file; on Windows it is written through (`MoveFileExW` with
   `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`). A failure gives `Error: cannot replace <path>`.

   Without `--force`, a rename MUST NOT replace a file: it is done with `renameat2()` and `RENAME_NOREPLACE` on
   Linux, `renamex_np()` and `RENAME_EXCL` on Apple systems, `MoveFileExW()` with `MOVEFILE_WRITE_THROUGH` and without
   `MOVEFILE_REPLACE_EXISTING` on Windows, or else `link()` then `unlink()`, which a tool that reaches these calls only
   through unsafe code or a native shim MAY use on every system (section 11.3 of the flightbox file format
   specification; the Rust and Java tools, and the Swift tool on Linux, see section 7). Where none of them is available
   (a file system without hard links), the tool checks that the final path does not exist, then renames. A file which
   appeared at the final path during the run, or a symbolic link there (even to nothing), gives
   `Error: <path> already exists (use --force to overwrite it)`, and is left as it is. Any other failure gives
   `Error: cannot rename <temporary file> to <path>`.
5. **Rollback.** When a rename of step 4 fails, the previous payload file is put back from `.old-NNN`, or, when there
   was none (always without `--force`), the new payload file is deleted if it was renamed. The temporary files are
   deleted. If the previous state cannot be
   restored, nothing is deleted, and the tool prints where each file is:

   ```
   Error: cannot restore the previous state of <payload file>; nothing was deleted:
     the previous payload file is <path>.old-NNN
     the new payload file is <path>
     the new cryptainer file is <path>
   ```

   The line of the previous payload file is printed only when one was moved aside, and the line of the new payload
   file only without `--bundle`. The new files are named by where they are at that moment, which can be their
   `.tmp-NNN` names.

6. **Clean-up.** After a successful commit, the `.old-NNN` file is deleted. A failure to delete it gives
   `Warning: cannot delete <path>.old-NNN, the previous version of <payload file>`, and the run still succeeds.
7. **Durability** (POSIX systems). The directory of the cryptainer file is then flushed (`fsync` of the directory,
   `EINVAL` meaning there is nothing to flush). A directory that cannot be opened for lack of permission (`EACCES`,
   `EPERM`, for example a `0300` drop-box directory) has nothing to flush either. Any other failure gives
   `Error: cannot synchronize the directory of <cryptainer file>` and exit 1, although the outputs are kept.

**Flightbox files.** With `--format flightbox`, there is a single output, written under its temporary name with or
without `--force` (section 3.4), and none of the `.tmp-NNN` and `.old-NNN` names above is used: the rename of the
temporary file is the commit, and needs no rollback.

- **Without `--force`**, the rename MUST NOT replace a file, with the calls of step 4. A flightbox file which
  appeared during the run gives `Error: <path> already exists (use --force to overwrite it)`, and is left as it is.
- **With `--force`**, steps 2 (permissions of a replaced regular file) and 3 (read-only flightbox file, Windows) apply
  to the temporary file and the flightbox file, and the rename replaces an existing flightbox file (`rename()`, or
  `MoveFileExW()` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`). A failure gives
  `Error: cannot replace <path>`. A leftover temporary file with the read-only attribute (Windows) is refused before
  it is deleted, with `Error: cannot replace <flightbox file>~ (read-only file)`.
- Any other failure of the rename gives `Error: cannot rename <temporary file> to <path>`. In every case, the
  temporary file is then deleted (section 3.4), and step 7 (durability) follows a successful rename.

### 3.7 `--bundle` and a leftover payload file

With `--bundle`, the cryptainer holds its payload ciphertext, and no payload file is written. A payload file left next
to it by an earlier offloaded cryptainer of the same name would pass for its payload, so:

- without `--force`, an existing `<cryptainer file>.payload` is refused like an existing output (section 3.5);
- with `--force`, it is moved aside before the cryptainer is renamed, and deleted once the cryptainer is in place
  (section 3.6, steps 4 to 6);
- if that file is one of the input files, it is refused (section 3.5), and never deleted.

With `--format flightbox`, `--bundle` has no effect, as in wacryptolib's `flightbox encrypt`: the flightbox file holds
its ciphertext anyway. A payload file next to it, `<flightbox file>.payload`, is neither refused nor deleted, since
readers of flightbox files ignore it.

### 3.8 Results and messages

On success, stdout holds the cryptainer path, then, unless `--bundle` was given, the payload path, one per line, as
built in section 3.3. With `--format flightbox`, it holds the path of the flightbox file alone. On failure, stdout is
empty.

On failure, stderr holds at least one `Error:` line. A rejected input (an invalid profile or metadata, a refused
cryptainer creation) gives exactly one line, a status error line (section 2.4).

Contexts of status error lines:

| Context | Step |
|---|---|
| `invalid device profile` | profile loading (3.4, step 5), with ` at <location>` when there is one |
| `invalid metadata` | metadata decoding (3.4, step 6) |
| `cryptainer creation failed` | encryptor creation (step 7) |
| `payload encryption failed` | a chunk (step 9) |
| `finalization failed` | finalization (step 10) |
| `cryptainer writing failed` | cryptainer output (step 12) |

Other error lines (besides those of sections 3.2, 3.3, 3.5 and 3.6):

```
Error: cannot read the command line
Error: the arguments are not valid Unicode
Error: cannot read the profile <path>
Error: cannot read the metadata <path>
Error: cannot open the input file <path>
Error: cannot read the input file <path>
Error: cannot write <path>
Error: cannot rename <temporary file> to <path>
Error: out of memory
```

`Error: cannot rename <temporary file> to <path>` occurs with `--format flightbox`, and for the other formats without
`--force` (section 3.6, step 4).

---

## 4. `wa_flightbox_test_driver`

### 4.1 Synopsis

```
wa_flightbox_test_driver SUBCOMMAND ARGUMENTS...
```

Each call runs one function of the port and prints one JSON object on stdout. The driver is a test tool. It reaches
internal functions of the port and a deterministic platform, and MUST NOT be shipped as a production tool. So it is
never installed, and left out of default builds where the build system allows it: C builds it only when
`BUILD_TESTING` is ON (with `WA_BUILD_TOOLS`), which is the CTest default, so a plain C build has it in its build tree
but installs no driver; Rust only with the `test-driver` feature of `wa_flightbox_host_tools`, and Go only with the
`wa_test_driver` build tag.

### 4.2 Arguments, output and exit codes

- **Byte strings** are given in hex, in any letter case, an even number of digits, `""` for no bytes; or as `@FILE`,
  for the raw bytes of a file, beyond the limits of command lines. Invalid hex or an unreadable `@FILE` is a usage
  error (`Error: invalid hex for <NAME>`, `Error: cannot read <file> for <NAME>`).
- **Numbers** are ASCII decimal digits, at most 2^64 − 1.
- **Output**: one JSON object, on one line, ending with a newline. Byte strings are lowercase hex strings, numbers
  are JSON integers, `"status"` holds a status name (section 2.4). Readers MUST parse it as JSON, not depend on key order or
  white space. Implementations SHOULD print the C layout, `{"key": value, "key": value}`, keys in the order of
  section 4.3. The extra fields of section 4.4 come where the port puts them: Rust, Go and Java print
  `implementation` first and their other extra fields just before `status`; the Swift driver prints compact JSON
  with sorted keys (section 7).
- **Data fields** are printed only when the status is `WA_STATUS_OK`, unless section 4.3 says otherwise. Exception, in
  C and Rust: tree fields are printed one format after the other, so if the WA-CBOR writer fails after the Extended
  JSON one succeeded, the object holds `"json"` next to the error status.
- **Tree fields**: where section 4.3 prints a tree (a cipherdict, a decoded document), it prints one field per format
  of the build, `"json"` and/or `"cbor"`, holding the tree serialized by that writer (encryptor specification, sections
  2.1 and 2.2).
- **Exit codes**: 0 when the subcommand ran, even if it reports an error status; 2 on usage errors (an unknown
  subcommand, a wrong argument count, an invalid argument, an unreadable `@FILE`), with the usage text on stderr; 1 on
  a failure of the driver itself (an unreadable file named by an option, not by `@`; a file that cannot be written; out
  of memory; stdout that cannot be written), with an `Error:` line on stderr, except when stdout cannot be written,
  where every port exits with 1 without a line. Out of memory is reported where the port can catch it (C and Java:
  `Error: cannot read an input file, or out of memory`; the C `hpke-seal` and `wrap-key` exit with 1 without a line),
  and is a crash elsewhere (section 7).

### 4.3 Subcommands

| Subcommand and arguments | Function | Output fields |
|---|---|---|
| `build-info` | identity of the build (section 4.4) | `backend`, `document_formats`, `status`, and the fields of section 4.4 |
| `symmetric-encrypt ALGO KEY IV_OR_NONCE PLAINTEXT` | one-shot encryption of `PLAINTEXT` into a cipherdict, with a given symkey (encryptor specification, section 3.4). `ALGO` is `AES_CBC`, `AES_EAX` or `CHACHA20_POLY1305`; `KEY` has 32 bytes; `IV_OR_NONCE` has 16 bytes (12 for `CHACHA20_POLY1305`) | tree fields, `status` |
| `hpke-seal x25519\|ml-kem-768 PK RANDOMNESS INFO AAD PLAINTEXT` | HPKE base mode seal (section 3.5), the KEM drawing its randomness from `RANDOMNESS`, replayed byte for byte; a draw beyond its end fails | `enc`, `sealed`, then always `consumed_randomness_length` (bytes drawn), `status` |
| `ml-kem-encapsulate PK COINS` | derandomized ML-KEM-768 encapsulation, after the public key check of profile loading. `PK` has 1184 bytes, `COINS` 32 | `kem_ciphertext`, `shared_secret`, `status` |
| `cbor-decode CBOR` | decode a WA-CBOR document, then serialize it back with every writer | tree fields, `status` |
| `serialize FORMAT symkey ALGO KEY IV_OR_NONCE` | serialization of a symkey, as a key cipher layer does, in `FORMAT` (`json` or `cbor`, a format of the build) | `serialized`, `status` |
| `serialize FORMAT shard WRITTEN_INDEX SHARD` | serialization of a Shamir shard; `WRITTEN_INDEX` is its 1-based index, 1 to 255 | `serialized`, `status` |
| `serialize FORMAT key-struct KEY_BYTES [METADATA_CBOR]` | serialization of the key struct of an asymmetric layer, with optional WA-CBOR metadata (`""` or absent for none) | `serialized`, `status` |
| `wrap-key FORMAT ALGO PUBLIC_KEY KEY_BYTES [METADATA_CBOR]` | asymmetric wrapping of a key struct with the system randomness, after the key checks of profile loading. `ALGO` is `RSA_OAEP`, `ECIES_X25519` or `ML_KEM_768`; for `RSA_OAEP`, `PUBLIC_KEY` is `MODULUS:EXPONENT`, both in hex, split at the last `:` (so that `MODULUS` can be an `@FILE` with a drive letter) | tree fields, `status` |
| `load-profile PROFILE_FILE` | load a device profile file (not a byte string: a path, `-` for stdin) | `status`, then always `location` (`""` when the status is `WA_STATUS_OK`) |
| `encrypt-cryptainer OPTIONS` | deterministic cryptainer (section 4.5) | section 4.5 |
| `batch` | batch mode (section 4.6), restricted drivers only | none |

Arguments of the wrong count or form are usage errors, as are a `FORMAT` the build does not have
(`Error: this build does not support the <format> format`, the format echoed as typed), an unknown algorithm, KEM or
structure name, and byte strings of the wrong length for `symmetric-encrypt` and `serialize FORMAT symkey` (key and IV
or nonce), `hpke-seal` (the public key) and `ml-kem-encapsulate`. An unreadable `PROFILE_FILE` is a driver failure
(exit 1).

### 4.4 `build-info`

| Field | Type | Required | Values |
|---|---|---|---|
| `implementation` | string | no (`"c"` when absent) | `"c"`, `"rust"`, `"go"`, `"java"`, `"swift"` |
| `backend` | string | yes | `"MBEDTLS"`, `"WOLFCRYPT"`, `"RUSTCRYPTO"`, `"GO_CRYPTO"` |
| `document_formats` | array of strings | yes | the formats of the build, among `"json"` and `"cbor"`, in this order; never `"flightbox"`, a layout available exactly when `"cbor"` is |
| `target_architecture` | string | no (`"native"` when absent) | `"wasm32"` for the `wasm32-wasip1` Rust build |
| `subcommands` | array of strings | no (all of section 4.3, `batch` excepted, when absent) | the subcommands offered by a restricted driver, `"batch"` included when it has batch mode |
| `status` | string | yes | `"WA_STATUS_OK"` |

A driver MAY add other fields, which readers MUST ignore (Go prints `fips140_enabled`, a boolean, `fips140_version`
and `go_version`). The OpenSpec change `unify-flightbox-encryptor-apis` adds the build information fields common to
every port (`version`, `test_support`, and `native_library_version` in the bindings).

A driver that cannot tell its build information fails with exit 1 (Java: when the native library is not a test-support
build).

### 4.5 `encrypt-cryptainer`

```
encrypt-cryptainer --profile FILE --input FILE --output-cryptainer FILE [--output-payload FILE]
                   [--format json|cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
encrypt-cryptainer --profile FILE --input FILE --output-flightbox FILE
                   [--format cbor] [--metadata FILE] [--chunk-size N] [--seed N] [--time T]
```

Options come in pairs, in any order; each one takes a value. `--profile`, `--input`, and either `--output-cryptainer`
or `--output-flightbox`, are required. `--output-flightbox` with `--output-cryptainer` or `--output-payload`, or with a
`--format` other than `cbor`, is a usage error; in a build without WA-CBOR, `--output-flightbox` gives
`Error: this build does not support the cbor format`, as a `--format cbor` would. Unlike the encryption tool, this subcommand reads whole files into memory, has no overwrite protection, and
runs on a deterministic platform, so that every port produces the same bytes from the same arguments.

| Option | Default | Meaning |
|---|---|---|
| `--profile FILE` | required | device profile file |
| `--input FILE` | required | payload file |
| `--output-cryptainer FILE` | required | cryptainer file, created or truncated |
| `--output-payload FILE` | none: inline ciphertext | offloads the payload ciphertext into this file, created or truncated |
| `--output-flightbox FILE` | none | writes a flightbox file instead (`docs/specifications/flightbox_file_format.md`), created or truncated, with WA-CBOR documents |
| `--format` | the build default (section 3.1) | document format |
| `--metadata FILE` | none | metadata, a WA-CBOR document |
| `--chunk-size N` | 0 | chunk size; 0, or a size above the payload length, gives the whole payload in one chunk. An empty payload gives one chunk of 0 bytes |
| `--seed N` | 1 | seed of the deterministic random generator |
| `--time T` | 17672256000000 (2026-01-01T00:00:00Z) | first value of the clock, in ten-thousandths of a second since the Unix epoch |

**Deterministic platform.** Ports MUST reproduce it exactly, together with the order of random draws of the encryptor
specification (section 6.8):

- the random generator is splitmix64, its 64-bit state starting at the seed. Each call that asks for `L` bytes draws
  `ceil(L / 8)` values, each written as 8 little-endian bytes, the unused bytes of the last value being dropped. A
  value is drawn by adding `0x9e3779b97f4a7c15` to the state, then mixing the new state
  `z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9; z = (z ^ (z >> 27)) * 0x94d049bb133111eb; z ^ (z >> 31)`, all modulo 2^64;
- the clock returns its current value, then adds 1 to it, at each call.

**Flightbox output.** With `--output-flightbox`, the driver creates a flightbox file encryptor over an in-memory
destination whose commits do nothing, gives it the payload in chunk calls of `--chunk-size` bytes, as above, and writes
the file directly at `FILE`, without a temporary name nor commits. The random draws, and so `random_call_count`, are
those of an offloaded run with `--format cbor` and the same arguments, whose cryptainer file is the tail of the
flightbox file and whose payload file holds its chunks (section 11.1 of the format specification). Batch mode (section
4.6) carries the option unchanged.

**Output.** The files are written only when the status is `WA_STATUS_OK`, the payload file first. Then the driver
prints:

| Field | Required | Meaning |
|---|---|---|
| `status` | yes | status of the whole operation: profile loading, metadata decoding, creation, chunks, finalization, writing |
| `location` | yes | location of the faulty item, `""` when there is none |
| `random_call_count` | SHOULD | number of calls to the random generator; a draw of zero bytes makes no call |
| `peak_allocated_bytes`, `leaked_block_count`, `unwiped_secret_release_count` | MAY | figures of an instrumented allocator (C only) |

An unreadable profile, payload or metadata file (`Error: cannot read an input file, or out of memory`) or a failure to
write an output (`Error: cannot write the output files`) is a driver failure (exit 1).

### 4.6 Batch mode

A driver whose start-up is slow (a JVM) MAY offer a batch mode, listed as `"batch"` in the `subcommands` field of
`build-info`. It is started as `wa_flightbox_test_driver batch`, with no other argument, and keeps running while
requests come in on stdin. Integers are 32-bit, big-endian, unsigned.

- **Request**: the argument count `N`, then `N` times the byte length of an argument and its UTF-8 bytes. The arguments
  are those of a single run, the subcommand first. `batch` itself is refused as a request: its response is a usage
  error (exit code 2, the usage on stderr).
- **Response**: the exit code, the length of the stdout bytes and the bytes, the length of the stderr bytes and the bytes,
  exactly what a single run with these arguments would give. Each response is flushed.

A request that throws (a bug) gets a response with exit code 1 and the error on its stderr, and the batch goes on,
except after a fatal error of the runtime (out of memory, stack overflow), after which the driver writes the response,
prints `Error: batch stopped after a virtual machine error` on its own stderr, and exits with 1.

The driver exits with 0 at the end of stdin, between requests. It exits with 1, with an `Error: batch request: ...`
line on its own stderr, on a truncated request, more than 4096 arguments, an argument longer than 16 MiB, or one that is
not UTF-8; and with `Error: cannot write a batch response: ...` when it cannot write a response.

Within a batch, `-` cannot name stdin (it carries the requests): it fails as an unreadable file, exit code 1 in the
response. The current directory is that of the driver process. A client MUST run a request that uses `-` or another current directory as a single run.

---

## 5. Platform notes

- **WebAssembly (`wasm32-wasip1` under Node.js).** The launchers `<tool>.mjs` run the tool under `node:wasi`
  (preview 1), with the environment of the process, stdin, stdout and stderr, and its exit code. The current
  directory is preopened as `.`. Every argument is examined, option values included: on POSIX systems, the top-level
  directory of each absolute path (also after `@`) is preopened as itself; on Windows, the drive of the current
  directory and each drive named by an absolute drive path are preopened as `/<letter>`, and those paths are rewritten
  to `/<letter>/...`, with forward slashes. As a result, under WASI:
  - relative paths that go above the current directory, UNC paths, drive-relative paths (`C:x`) and root-relative
    paths (`\dir\x`) are not reachable;
  - a preopen whose directory does not exist (`-o /nonexistent/x`) makes Node.js fail before the tool starts (exit 1,
    with a JavaScript stack trace, not an `Error:` line);
  - the paths printed on Windows are the rewritten ones;
  - there are no permission bits, nor read-only attribute;
  - on Windows, a `:` in the file name of the output basename is not refused, the check of section 3.3, step 3,
    being made by the native Windows builds only: `-o ab:c` encrypts the whole input, then fails at the commit with
    `Error: cannot rename <temporary file> to <path>` (without `--force`) or `Error: cannot replace <path>` (with
    it), and exit 1. When no file `ab` existed, an empty file `ab` is left behind (the alternate data stream was
    created, then removed); an existing `ab` keeps its content, and no stream remains;
  - outputs being inputs are compared lexically, the current directory being `/` for the tool: links are never
    detected, two spellings of one file are missed, and two different files can be taken as the same (a relative `x`
    and an absolute `/x`), which is why the interop suite skips that test for such builds;
  - Node.js prints a warning line on stderr unless it runs with `--no-warnings`, which the interop suite passes, not the
    launcher.
- **Java.** The JVM reads its arguments in the ANSI code page on Windows, so names outside it cannot be passed. The
  tools look for the native library next to their JARs, and set the system property
  `org.witnessangel.flightbox.library.path` to it when it is there and the property is not set already (it can be set
  through `JAVA_OPTS` in the start scripts); otherwise the library is looked for in `java.library.path`, then in the
  desktop natives JAR (not part of the installation of the host tools). The Java CLI decodes `-m` metadata with a
  function that only test-support builds of the native library have, which the installation of the host tools ships.
- **Swift.** The tools run on macOS and Linux only, so the Windows rules of sections 3.5 to 3.7 do not apply to them.
  They link the test-support build of the native library, whose function `wa_ffi_test_check_metadata_decoding` decodes
  `-m` metadata. Their test driver only offers `build-info`, so the interop suite runs the file tests of
  `wa_flightbox_encrypt_file_cli` against them and skips the tests needing another subcommand.

---

## 6. Interoperability suite

The pytest suite of `ports/reimplementations/c-language/tests/interop/` runs against every build that has these two
tools. It is configured through environment variables only:

| Variable | Meaning |
|---|---|
| `WA_FLIGHTBOX_C_BUILD_DIR` | directories holding the two tools, separated by `os.pathsep` (`:` on POSIX systems, `;` on Windows), in order; when empty, every test is skipped except those that need no build; a listed directory without the tools is an error |
| `WA_FLIGHTBOX_NODE` | Node.js executable for the `.mjs` launchers (`node` by default) |
| `WA_FLIGHTBOX_NO_BATCH` | any value other than `""` or `0` runs one process per driver call, even for drivers with batch mode |
| `JAVA_HOME` | JVM used by the Java start scripts |

The suite finds each tool in a build directory as `<tool>.exe`, `<tool>.bat` or `<tool>` on Windows, `<tool>` or
`<tool>.exe` elsewhere, or else as `<tool>.mjs`, run with Node.js (`--no-warnings`). It runs `build-info` once per build,
and names the build `[implementation-][architecture-]<backend in lowercase>-<formats joined by +>`, without
implementation for C and without architecture for native builds (`mbedtls-json+cbor`, `go-go_crypto-json+cbor`,
`rust-wasm32-rustcrypto-json+cbor`). Tests are parametrized by build and by document format of the build.

How the suite uses the tools, which ports MUST support:

- a driver call MUST exit with 0 and print one JSON object; byte strings are given in hex while their raw bytes fit in
  a budget of 8 KiB per call (16 KiB of hex text), and as `@FILE` beyond; the budget is filled in argument order, so a
  small argument after one sent as a file can still be inline;
- a test that needs a driver subcommand not listed in `subcommands` is skipped for that build;
- batch mode is used when the build lists `batch`, the variable above allows it, and no argument is `-`; the batch
  process lives for the whole session, and is restarted when it ends without answering or when the current directory
  changes;
- every tool run has a 600-second timeout;
- the CLI tests (`test_c_flightbox_cli_files.py`) check sections 3.2 to 3.8: chunk sizes accepted and refused, stdin used
  once, outputs being inputs, existing outputs with and without `--force`, rollback when the cryptainer cannot be
  replaced, the leftover payload file of `--bundle`, files locked or read-only on Windows, permissions kept on POSIX
  systems, names outside ASCII, and NFC output names, the same in every build (section 2.5), interrupted runs, an
  output appearing during a run, symbolic links to nothing at output and temporary file names, and a write-only output
  directory; the rejection tests
  (`test_c_flightbox_rejections.py`) check the status error line of each rejected input, an empty stdout, no output file
  and a non-zero exit;
- the parity tests compare the outputs of `encrypt-cryptainer` across builds, byte for byte;
- the flightbox file tests (`test_flightbox_file_interop.py`) run on the builds with `cbor` (section 11.4 of
  `docs/specifications/flightbox_file_format.md`):
  1. the `--output-flightbox` files of every pair of builds are identical, for each corpus profile, with several chunk
     sizes, 1 and sizes which are not multiples of 16 included;
  2. in each build, the tail of the flightbox file equals the `--output-cryptainer` file of the same arguments with
     `--format cbor` and `--output-payload`, its chunks hold the bytes of that payload file, and `random_call_count`
     is the same; the file follows the rules for writers (chunk lengths in their shortest form, no empty chunk,
     nothing after the tail), which wacryptolib's reader does not check;
  3. wacryptolib loads each flightbox file as `FINISHED`, with no finding, its head equals its tail with the late
     fields reset, and it decrypts to the payload;
  4. each file cut at every item boundary before the tail, saved as `<name>.flightbox~`, loads as `STARTED` with no
     finding;
  5. `wa_flightbox_encrypt_file_cli --format flightbox` follows sections 3.2 to 3.8: output names (`.flightbox`
     typed in any case), a leftover temporary file refused without `--force` and replaced with it, an existing
     flightbox file kept by a failed forced run, no temporary file left by a failure, an interrupted run leaving only
     the temporary file, a read-only leftover temporary file refused on Windows, a write-only output directory,
     `--bundle` without effect, and the refusal of builds without `cbor`.

---

## 7. Differences between ports (informative)

As of 2026-12-27. "C" is the reference; a port not named on a row behaves like C.

| Topic | Differences |
|---|---|
| Arguments that cannot be converted to Unicode | C: on Windows, `Error: cannot read the command line` and exit 1, no check on POSIX systems. Rust, Go and Swift (on every system, so they cannot take a non-UTF-8 file name on POSIX): `Error: the arguments are not valid Unicode`, the usage and exit 2. Java: no check, the JVM replacing such characters (by `?` or a best-fit character with the ANSI code page of Windows; non-ASCII names need a UTF-8 locale on POSIX); under WASI, Node.js replaces them before the tool runs. The C driver converts its arguments to UTF-8 on Windows as the C CLI does (`Error: cannot read the command line` and exit 1 when it cannot); the Rust, Go and Swift drivers refuse invalid ones with the usage and exit 2, without an `Error:` line |
| Names that are not valid Unicode (section 2.5) | C keeps such an output basename as given. Rust and Go refuse the argument (exit 2, see the row above), so they never have to convert one. The JVM (on Linux) and Swift's `CommandLine.arguments` repair invalid UTF-8, replacing it by U+FFFD before the tool sees it, so the Java and Swift tools cannot keep such a name as given and create the repaired name; under WASI, Node.js does the same. This is unchanged by the NFC conversion |
| NFC names on Apple systems and Windows (section 2.5) | The JVM of macOS creates files under NFD names whatever the names it is given, so the Java tool and helper write NFC names that the file system shows decomposed; Swift passes the UTF-8 bytes of the path, not Foundation's file system representation, which would decompose them. On Windows, the java launcher reads its arguments in the ANSI code page, so a combining mark such as U+0301 reaches the Java tool as `?`, and the interop suite skips its NFC check for Java there |
| Same-file check (Rust, Windows) | Rust uses the `same_file` crate, which opens both paths for reading: an output that cannot be read is never recognised as an input. C opens them without access rights, and Go compares the file indexes of `os.Stat`. On POSIX systems, all three compare the device and inode from `stat` |
| Formats of the build | Go, Java and Swift always have both formats: the usage always says `(default: json)` and the format check never fails |
| Usage text | Rust, Java and Swift word the `--bundle` and `--force` lines differently |
| Payload output creation | C creates it before the encryptor (section 3.4, step 8); Rust, Go, Java and Swift after |
| Read-only check before the commit (Windows) | For the cryptainer formats, Java has none (it has one for flightbox files): a read-only payload file is moved aside and replaced, then Java warns that it cannot delete its `.old-NNN` copy (exit 0, the copy left behind); a read-only cryptainer file makes the last rename fail: `Error: cannot replace <path>` without ` (read-only file)`, rollback, exit 1. The `wasm32-wasip1` build of Rust has no check, WASI having no read-only attribute (section 5). Go and native Rust builds behave like C. The suite tests the read-only payload case for C, Go and Rust |
| Permissions kept on replacement, `0644` default | For the cryptainer formats, Java and Swift create files with `0666` narrowed by the umask, and do not keep the permissions of replaced files (they behave like C for flightbox files). Go and native Rust builds behave like C. The suite tests this for C, Go and Rust |
| Directory flush after the commit | For the cryptainer formats, Java and Swift have none (both flush it for flightbox files) |
| Outputs without `--force` (section 3.6) | Java and Swift write the cryptainer formats at their final paths, so an interrupted run can leave a partial file there, and an output that appears during the run gives `Error: cannot create <path> (existing file?)` |
| Directory that cannot be opened (section 3.6, step 7) | Java and Swift fail with `Error: cannot synchronize the directory of <path>` and exit 1, for flightbox files, the only outputs whose directory they flush |
| Hint after `cannot create <path> (temporary file)` (section 3.6, step 1) | Java and Swift do not print it |
| Colons in output basenames (section 3.3, step 3, Windows) | The `wasm32-wasip1` build of Rust has no check: `-o ab:c` encrypts the input, then fails at the commit, and can leave an empty file `ab` (section 5). The suite skips the WASI builds for these cases |
| Renames on Windows | Rust uses `std::fs::rename`, Java `Files.move` with `ATOMIC_MOVE`, without write-through (C and Go pass `MOVEFILE_WRITE_THROUGH`). The system can hold a file just written or read for a moment (an antivirus, the indexer), which makes `std::fs::rename` fail with access denied where `MoveFileExW` succeeds, so native Rust builds retry a replacing rename refused with access denied every 10 ms for up to 3 seconds before `Error: cannot replace <path>`; a file held longer, such as one kept open by another process without sharing for deletion, makes the run fail that much later, with the same error and rollback |
| Flightbox file rename without `--force` | Rust, which has no unsafe code, uses `link()` then `unlink()` (`std::fs::hard_link`, `CreateHardLinkW` on Windows) on every system, falling back to a check then a rename where hard links fail (under WASI, depending on the runtime); after a hard link whose temporary name cannot be removed, it removes the new link and fails with `Error: cannot rename <temporary file> to <path>`; Java uses `Files.createLink()` then a deletion on every system, Windows included; Swift uses `renamex_np()` on Apple systems, and `link()` then `unlink()` on Linux |
| Status of write failures | Java and Swift report every failure of the cryptainer output as `WA_STATUS_SINK_WRITE_FAILURE`, in the context `cryptainer writing failed`. In Java, the finalization flushes the payload buffer (64 KiB), so a failure of the last buffered write comes as `finalization failed` with `WA_STATUS_SINK_WRITE_FAILURE`, and `Error: cannot write <payload file>` is left for a failure of the sync or of the close. Swift handles the payload output like C, with a 64 KiB buffer |
| Error locations | C truncates them to 255 bytes, never inside a `\xNN` escape; Swift to 4095 bytes (the capacity of its location buffers), at a UTF-8 character boundary only, so possibly inside an escape; Rust and Go print them whole, without truncation (a key of 200 `é` gives a location of 1,600 bytes) |
| Java and Swift metadata check | the Java and Swift CLIs decode metadata through a test-support function of the native library |
| `build-info` | Every port prints `implementation` (C `"c"`, Rust `"rust"`, with `target_architecture: "wasm32"` for WASI); Go adds `fips140_enabled`, `fips140_version`, `go_version`; Java and Swift add `subcommands` |
| Java test driver | restricted to `build-info`, `load-profile`, `encrypt-cryptainer` and `batch`; no `@FILE` or hex arguments |
| Swift test driver | restricted to `build-info`; any other argument list gives the usage on stderr and exit 2, without an `Error:` line, so the parity tests, the flightbox file tests based on `--output-flightbox`, and the rejection tests skip the Swift build; its `wa_flightbox_encrypt_file_cli` is checked against the Rust one by the Swift build script. It prints compact JSON with sorted keys (`{"backend":…,"document_formats":…,"implementation":"swift","status":…,"subcommands":…}`), not the C layout |
| `encrypt-cryptainer` output | Rust, Go and Java print `status`, `location`, `random_call_count`, without the allocator figures. Java reads the count from its encryptor once created (the creation makes every draw), so it prints 0 when the creation fails, where a failure of the crypto backend after a draw would give the draws made in the other ports; no valid profile gives such a failure |
| Large numbers in the driver | C saturates values above 2^64 − 1; Rust, Go and Java refuse them |
| Driver output on a late failure | C prints field by field, so a failure can leave a partial object (exit 1); the others print the object whole |
| Crashes | Rust: a panic exits with 101 in debug builds (those the suite uses); release builds abort (`panic = "abort"`: SIGABRT, 134, on POSIX, `0xC0000409` on Windows), and a failed allocation aborts in every build. WASI builds are release builds, so a panic is a trap: exit 1 with a JavaScript stack trace. Go: panics and allocation failures (a 1 GiB chunk) exit with 2. Java: an uncaught exception or error (a missing native library, an out-of-memory error outside the guarded allocations) prints `Exception in thread "main"` and a stack trace, exit 1; in batch mode, this goes into the response. Swift: a runtime trap (such as a failed allocation while reading a file) ends the process on a signal (SIGILL or SIGTRAP, depending on the processor), without an `Error:` line |

---

## 8. Open points

Decisions to take before this draft becomes normative:

1. **Divergences of section 7.** Bring Java and Swift to the C file handling (read-only check, permissions,
   directory flush, write-through renames, temporary files without `--force`, a directory that cannot be opened having
   nothing to flush), and Rust for the write-through renames and, on Windows, a same-file check that does not open the
   files, or relax sections 3.5 to 3.7 into SHOULD for these points. Possibly move the read-only check before the
   encryption in every port (section 3.4).
2. **Unconvertible arguments.** Choose between exit 1 (C, on Windows) and a usage error with exit 2 (Rust, Go,
   Swift), and apply it to both tools of every port.
3. **Error line layout.** The change `unify-flightbox-encryptor-apis` (design D6) moves library error messages to
   `WA_STATUS_<NAME>: <description> (at <location>): <detail>`. Decide whether the status error lines of section 2.4
   follow it, which needs the regular expression of the rejection tests to change, or keep their current form.
4. **`random_call_count`.** Make it required. Every driver offering `encrypt-cryptainer` prints it, Java's since
   2026-12-22, and the flightbox file tests (section 6) fail when it is missing.
5. **Crashes.** Decide whether tools catch panics and runtime errors and turn them into exit 1, so that no crash uses
   the usage-error code 2 (Go).
6. **Where the ports' requirements point.** Once this document is normative, the requirements on host tools in the C,
   Rust, Go, Java and Swift OpenSpec specs can refer to it instead of to the C tools.
