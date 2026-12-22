## ADDED Requirements

### Requirement: Swift file encryption tool
The Swift layer SHALL come with a host command-line tool named `wa_flightbox_encrypt_file_cli`, running on macOS and Linux, which encrypts a file into a cryptainer through the public API of the Swift layer, with the randomness and the clock of the operating system.

#### Scenario: Encrypt a file from the command line
- **WHEN** the tool is run with a device profile exported from the compatibility corpus, a WA-CBOR metadata file and a payload file, once per document format, offloaded and with `--bundle`
- **THEN** it exits with status 0 and prints the path of the cryptainer file, then that of the payload file when offloaded, and wacryptolib decrypts each result to the payload, with its metadata

### Requirement: Swift tool command line like the Rust tool
The Swift tool SHALL have the options, defaults, help text, output lines, error messages and exit statuses of the Rust tool of the same name in a build with both document formats: status 0 on success and for `--help`, 1 for a failure, 2 for a usage error.

#### Scenario: Same help and usage errors as the Rust tool
- **WHEN** the Swift and Rust tools are run with `--help`, then with an unknown option, an option without its value, an unknown format, an invalid chunk size, a second input file, no profile, and stdin used twice
- **THEN** their standard outputs, standard errors and exit statuses are identical

#### Scenario: Argument that is not valid Unicode
- **WHEN** an argument is not valid UTF-8
- **THEN** the tool prints the error of the Rust tool and the usage, exits with status 2, and creates no file

### Requirement: Swift tool error reports
The Swift tool SHALL report a refused input on one line of its standard error, with the context, status description, status name and location that the Rust tool gives for the same input. It SHALL report metadata that cannot be decoded as invalid metadata, and decoded metadata refused by the encryptor as a failed cryptainer creation.

#### Scenario: Rejected device profile
- **WHEN** the tool is run with each rejected device profile of the interoperability suite
- **THEN** it exits with status 1, reports the status and location that the suite expects, and creates no file

#### Scenario: Metadata nested too deeply
- **WHEN** the tool is run with metadata nested over 64 levels, then over 65 levels
- **THEN** the first is reported as a failed cryptainer creation and the second as invalid metadata, both with the nesting-too-deep status, and no file is created

### Requirement: Swift tool output file names
The Swift tool SHALL name its outputs like the other tools: a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` of the basename, in any letter case, is replaced by the lowercase suffix of the format, and the payload file is named after the cryptainer file with `.payload` appended.

#### Scenario: Typed suffix normalized
- **WHEN** the tool is run with the output basename `Clip.CRYPT` and the WA-CBOR format
- **THEN** it writes `Clip.crypt.cbor`

### Requirement: Swift tool output files
The Swift tool SHALL:
- refuse existing output files, the payload file included when the cryptainer is inline, unless `--force` is given;
- refuse an output file that is one of its input files, whatever the path or link used, even with `--force`;
- create no output file before the profile, the metadata and the options are accepted;
- complete the payload file, written to the storage device, before the cryptainer file is created.

#### Scenario: Existing output refused
- **WHEN** an output file already exists and the tool is run without `--force`
- **THEN** it exits with status 1 before encrypting anything, and the existing file is unchanged

#### Scenario: Output being an input
- **WHEN** the payload output file is the input file, under another spelling or through a hard link, and `--force` is given
- **THEN** the tool exits with status 1, and the input file is unchanged

#### Scenario: Names outside ASCII
- **WHEN** the input, profile, metadata and output names hold accented and Japanese characters
- **THEN** every file is found or created under the exact name given, and the printed paths are those names

### Requirement: Swift tool failure safety
On failure, the Swift tool SHALL delete the files that it created and leave existing files unchanged. With `--force`, it SHALL replace existing outputs only once their new versions are complete, and together: when one cannot be replaced, the other is put back. When the previous state cannot be restored, it SHALL delete nothing and print where each file is.

#### Scenario: Failed forced run
- **WHEN** both outputs exist and the tool, run with `--force`, fails while reading the payload
- **THEN** both are unchanged, and no temporary file is left

#### Scenario: Cryptainer that cannot be replaced
- **WHEN** the tool is run with `--force` while a directory is at the path of the cryptainer file
- **THEN** it exits with status 1, and the previous payload file is back in place

#### Scenario: Forced bundle
- **WHEN** the tool is run with `--bundle --force` over a previous offloaded cryptainer
- **THEN** the new inline cryptainer replaces it, and the previous payload file is removed

### Requirement: Swift host tools packaging
The Swift host tools SHALL be in a Swift package separate from the `WAFlightbox` package, which SHALL gain no product, target or dependency from them. They SHALL be built over a test build of the native library, without warnings in the Swift 6 language mode, and SHALL pass the check against trapping constructs applied to the Swift layer.

#### Scenario: App package unchanged
- **WHEN** the products and the Xcode schemes of the `WAFlightbox` package are listed
- **THEN** they are the library product and the scheme `WAFlightbox` alone, and the iOS simulator tests run through that scheme

### Requirement: Swift tool in the interoperability suite
A `wa_flightbox_test_driver` SHALL stand next to the Swift tool. Its `build-info` SHALL report the implementation `swift`, the crypto backend, both document formats and `build-info` as its only subcommand. The shared pytest suite SHALL run its tool tests on the Swift build, skip for it the tests needing another subcommand, and keep comparing the other builds with each other when the Swift build is listed with them.

#### Scenario: Suite over the Swift build
- **WHEN** the suite is run with the directory of the Swift tools
- **THEN** every output file and rejection test that the Rust tool passes on that platform passes, and the tests needing other subcommands are reported as skipped

#### Scenario: Parity tests with the Swift build listed
- **WHEN** the suite is run with the Swift build, a Rust build and a C build
- **THEN** the parity tests compare the Rust and C builds and are not skipped
