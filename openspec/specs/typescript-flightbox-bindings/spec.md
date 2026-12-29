# typescript-flightbox-bindings Specification

## Purpose

Lets browser pages, Node.js, Deno and Bun programs create Witness Angel cryptainers from TypeScript or JavaScript, through a typed API over the WebAssembly build of the Rust flightbox encryptor, shipped as one ES module package with no runtime dependency.

## Requirements

### Requirement: Module instantiation
The package SHALL provide an asynchronous initialization function. It SHALL:
- locate the WebAssembly file shipped beside the package's modules;
- or take it from the caller, as bytes, a URL, a fetch `Response` or a compiled `WebAssembly.Module`.

It SHALL also provide a synchronous initialization from bytes or a compiled `WebAssembly.Module`.

#### Scenario: Default location in a browser
- **WHEN** a page served with the package's files imports the package and awaits the initialization function without arguments
- **THEN** the module is fetched from beside the package's JavaScript, and a profile can then be loaded

#### Scenario: Default location in Node.js
- **WHEN** a Node.js program imports the package from `node_modules` and awaits the initialization function without arguments
- **THEN** the WebAssembly file is read from the package directory without any network access

#### Scenario: Synchronous initialization in a worker
- **WHEN** a Web Worker receives the module's bytes and calls the synchronous initialization with them
- **THEN** the package is usable in that worker without any `await`

### Requirement: Initialization retry and idempotence
Initialization SHALL be idempotent within one JavaScript realm. A failure to fetch, compile or instantiate the module SHALL be thrown as the internal error, with the original error as `cause`, and SHALL leave a later initialization call free to retry.

#### Scenario: Retry after a failed fetch
- **WHEN** initialization fails because the WebAssembly file cannot be fetched, then is called again with a working source
- **THEN** the first call throws the internal error with the original error as `cause`, and the second succeeds

### Requirement: Use before initialization and import side effects
Every other function of the package SHALL fail with the wrong-state error before initialization. Importing the package SHALL NOT start any network or file access, nor require top-level `await` from the importer.

#### Scenario: Call before initialization
- **WHEN** a profile is loaded before initialization
- **THEN** the wrong-state error is thrown

### Requirement: TypeScript encryptor API
After initialization, the package SHALL expose:
- a device profile type, loaded from a `Uint8Array`, with optional limits;
- an encryptor created from a profile, optional metadata and options, with either an inline or an offloaded ciphertext;
- a one-call helper encrypting a whole `Uint8Array` payload into an inline cryptainer.

These calls SHALL be synchronous.

#### Scenario: Offloaded encryption under Node.js
- **WHEN** a Node.js program loads a corpus-derived profile, creates an offloaded encryptor, feeds a 1 MiB payload in 4096-byte chunks, writes each returned array and then the remaining payload ciphertext to a payload file, and writes the cryptainer to a cryptainer file, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

### Requirement: Chunk and finalization calls
A chunk call SHALL take a `Uint8Array` of any length, including zero, and return a `Uint8Array` of the payload ciphertext bytes it produced, possibly empty. Finalization SHALL return a plain object that holds:
- the remaining payload ciphertext;
- the cryptainer document;
- its document format;
- its lowercase cryptainer suffix.

#### Scenario: Empty chunk
- **WHEN** an empty `Uint8Array` is passed to a chunk call
- **THEN** a `Uint8Array` is returned, possibly empty, and the encryptor stays usable

### Requirement: Ownership of arrays
Returned byte arrays SHALL be owned by the caller, backed by their own `ArrayBuffer` and never views into WebAssembly memory. A chunk argument SHALL be read during the call only and never retained.

#### Scenario: Views and subclasses
- **WHEN** chunks are given as `Uint8Array` views with non-zero byte offsets, as Node.js `Buffer`s, and as fresh arrays holding the same bytes
- **THEN** exactly the viewed bytes are encrypted, and the outputs are identical

### Requirement: Chunk argument type
A chunk argument that is not a `Uint8Array` SHALL be rejected with the invalid-argument error, never encrypted as an empty or zeroed chunk.

#### Scenario: Wrong chunk type
- **WHEN** a chunk is given as an `ArrayBuffer`, a `DataView`, a `Uint16Array` or a string
- **THEN** the call throws the invalid-argument error and the encryptor enters the failed state

### Requirement: Closing profiles and encryptors
Profiles and encryptors SHALL provide an idempotent `close()`, allowed in any state, and `[Symbol.dispose]` where the runtime defines `Symbol.dispose`. Closing an encryptor before finalization SHALL abandon the cryptainer and wipe its secrets.

#### Scenario: Scoped disposal
- **WHEN** an encryptor is declared with `using` in a runtime defining `Symbol.dispose`, fed one chunk, and its scope is left without finalization
- **THEN** the encryptor is closed, and a later call on a retained reference throws the wrong-state error

### Requirement: Single use of an encryptor
An encryptor SHALL be finalized at most once. After finalization, after a failed call, or after it is closed, every operation on it SHALL throw the wrong-state error and return no bytes.

#### Scenario: Chunk after finalization
- **WHEN** a chunk is submitted to an encryptor already finalized
- **THEN** the call throws the wrong-state error

### Requirement: Independence of profiles and release by the garbage collector
Closing a profile SHALL NOT affect encryptors already created from it. Objects that the caller drops without closing SHALL be released and wiped when the garbage collector reclaims them, where the runtime supports finalization registries.

#### Scenario: Profile closed first
- **WHEN** a profile is closed after an encryptor was created from it, and the encryptor is then fed and finalized
- **THEN** the cryptainer is valid

### Requirement: TypeScript errors
Every error of the package SHALL be thrown as an instance of one exported error class extending `Error`. Each SHALL expose:
- its category as a string named after the status name without its prefix (e.g. `MISSING_PUBLIC_KEY`);
- the full status name (e.g. `WA_STATUS_MISSING_PUBLIC_KEY`);
- the description of the Rust library;
- the error location, empty when there is none.

#### Scenario: Catching one category
- **WHEN** a profile with a cryptoconf holding a signature conf is loaded
- **THEN** the error thrown is an instance of the package's error class, its category is `UNSUPPORTED_SIGNATURE`, and its status name is `WA_STATUS_UNSUPPORTED_SIGNATURE`

#### Scenario: Error location
- **WHEN** a profile whose second key cipher layer of the first payload layer references a trustee without a public key entry is loaded
- **THEN** the error's location is `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

### Requirement: Error categories in the declarations
The TypeScript declarations SHALL type the category as a union of the 17 category names.

#### Scenario: Category union
- **WHEN** the declarations are compiled
- **THEN** the category of an error is typed as a union of the 17 category names

### Requirement: Wrapped runtime exceptions
A JavaScript exception from the runtime during a call SHALL be wrapped in the internal error or the out-of-memory error, the original being kept as `cause`. Examples are a `RangeError` when allocating a returned array, or a failing random generator.

#### Scenario: Failing random generator
- **WHEN** the random generator throws during a call
- **THEN** the call throws the internal error with the original exception as `cause`

### Requirement: Instance termination
When a WebAssembly trap occurs during a call (a panic, an allocation failure inside the Rust library, a stack overflow), the package SHALL throw the internal error, marked as a terminated instance, with the trap as `cause`.

#### Scenario: Trap during a chunk
- **WHEN** a test build triggers a trap inside a chunk call
- **THEN** the call throws the internal error marked as terminated, and a following chunk call on another encryptor, and a following profile load, throw the same marked error without calling into WebAssembly

### Requirement: Calls after termination
After a trap, the package SHALL refuse every later call on every object of that instance, and every new profile load in that realm, with the same marked internal error, without re-entering WebAssembly.

#### Scenario: Profile load after a trap
- **WHEN** a trap occurred and a new profile is loaded in the same realm
- **THEN** the marked internal error is thrown without entering WebAssembly

### Requirement: Recovery documentation
The documentation SHALL state that recovery requires a new realm, such as a new worker, and SHALL NOT claim any in-place recovery.

#### Scenario: Documented recovery
- **WHEN** the documentation of instance termination is read
- **THEN** it states that recovery needs a new realm and claims no in-place recovery

### Requirement: Metadata as JavaScript values
Creation calls and the one-call helper SHALL take the metadata as an optional `CryptainerMetadata` argument, built from a JavaScript value tree or from WA-CBOR bytes, and not as an option. Any other value, and the removed `metadata` and `metadataCbor` options, SHALL be the invalid-argument error. Key order SHALL NOT affect the output.

#### Scenario: Metadata tree in the cryptainer
- **WHEN** a cryptainer is created with the metadata `{device_id: "fb-07", sequence: 42, counter: 2n ** 40n, session: <UUID>}` and one `RSA_OAEP` layer
- **THEN** wacryptolib reads the same map, with integer and UUID values, from `cryptainer_metadata` and from the decrypted key struct

#### Scenario: Map and object give the same bytes
- **WHEN** the same metadata is given once as a `Map` with keys inserted in reverse order and once as a plain object, under deterministic randomness
- **THEN** the two cryptainers are byte-identical

#### Scenario: Metadata from WA-CBOR bytes
- **WHEN** the WA-CBOR bytes of a metadata map are given through the WA-CBOR form of the metadata argument, under deterministic randomness
- **THEN** the cryptainer is byte-identical to the one created from the same map given as a tree

#### Scenario: Metadata as an option
- **WHEN** an encryptor is created with a `metadata` or `metadataCbor` field in its options
- **THEN** creation throws the invalid-argument error at that option

### Requirement: Value types accepted in metadata
A metadata value tree SHALL be built from:
- `null` and booleans;
- `bigint` values in the signed 64-bit range, and `number` values that are safe integers;
- strings that are well-formed UTF-16;
- `Uint8Array` values, as byte strings;
- instances of the package's UUID class;
- arrays without holes;
- maps, as `Map` objects with string keys or plain objects with their own enumerable string keys.

#### Scenario: Plain object prototypes
- **WHEN** a metadata map is given as a plain object with the prototype `Object.prototype` or `null`
- **THEN** it is accepted and its own enumerable string keys are converted

### Requirement: Refusals of the metadata conversion
The conversion SHALL refuse:
- with the unsupported-type error: other numbers (non-integers, unsafe integers, NaN, infinities), `bigint` values outside the signed 64-bit range, `undefined`, functions, symbols, dates and other object types;
- with the invalid-argument error: strings with lone surrogates, arrays with holes, `Map` keys that are not strings, symbol keys;
- with the nesting-too-deep error: trees, including cyclic ones, deeper than the nesting limit.

#### Scenario: Float refused
- **WHEN** the metadata `{ratio: 0.5}` is given
- **THEN** creation throws the unsupported-type error with a location naming `ratio`, before any random draw

#### Scenario: Cyclic tree refused
- **WHEN** a metadata object that contains itself is given
- **THEN** creation throws the nesting-too-deep error

### Requirement: Location of metadata refusals
Each refusal of the metadata conversion SHALL carry the path of the offending value as its location.

#### Scenario: Path of the offending value
- **WHEN** a metadata tree holds a float at `a.b[1]`
- **THEN** the error location is the path of that value

### Requirement: Rust library rules on metadata
The rules of the Rust library SHALL apply to both metadata forms before any random draw: a map at the top, no duplicate keys, no single-key map whose key is an Extended JSON keyword.

#### Scenario: Duplicate key
- **WHEN** metadata bytes hold a map with a duplicate key
- **THEN** the Rust library's error is thrown before any random draw

### Requirement: Limits as a typed object
Limits SHALL be given as an object with optional fields: key cipher nesting depth, CBOR nesting depth, largest RSA modulus in bits. Omitted fields SHALL take the defaults of the Rust library: 8, 64 and 4096.

#### Scenario: Defaults
- **WHEN** a profile is loaded and an inline encryptor created without limits nor options
- **THEN** they behave as with 8, 64, 4096 bits, Extended JSON and 4096-byte slices

### Requirement: Options as a typed object
Options SHALL be given as an object with two optional fields: document format (`"json"` or `"cbor"`) and payload processing slice size. Omitted fields SHALL take the defaults of the Rust library: Extended JSON and 4096. No option SHALL select the ciphertext location, which the creation call chooses; the removed `ciphertextLocation` option SHALL be the invalid-argument error.

#### Scenario: Omitted options
- **WHEN** an encryptor is created with no options
- **THEN** it uses Extended JSON and a slice size of 4096

#### Scenario: Removed location option
- **WHEN** an inline encryptor is created with the option `ciphertextLocation: "offloaded"`
- **THEN** creation throws the invalid-argument error at `options.ciphertextLocation`

### Requirement: Validation of limits and options
A field that is not an integer, or a value outside the ranges of the Rust library, SHALL be rejected with the invalid-argument error before any profile is loaded or any random draw.

#### Scenario: CBOR depth above the format maximum
- **WHEN** limits with a CBOR nesting depth of 65 are given to profile loading
- **THEN** loading throws the invalid-argument error

### Requirement: Web Streams adapter
A separate entry point of the package SHALL turn an offloaded encryptor into a writable and readable pair of streams, usable with `pipeThrough`, from payload chunks to payload ciphertext chunks, with a promise of the finalization result settled when the stream closes.

#### Scenario: Piping a file through the stream
- **WHEN** a 10 MiB readable byte stream is piped through the adapter of an offloaded encryptor into a collecting writable stream
- **THEN** the collected bytes followed by the remaining payload ciphertext of the settled result are the payload ciphertext that wacryptolib decrypts with the result's cryptainer

### Requirement: Web Streams availability
Runtimes without Web Streams SHALL be able to use the main entry point without loading the adapter.

#### Scenario: Runtime without Web Streams
- **WHEN** the main entry point is imported in a runtime without Web Streams
- **THEN** it loads and works without the adapter

### Requirement: Errors and abort of the stream
An error of the encryptor or of the stream SHALL error the stream, close the encryptor and reject the promise with that error. Aborting or cancelling the stream SHALL close the encryptor.

#### Scenario: Aborted stream
- **WHEN** the writable side is aborted after one chunk
- **THEN** the promise rejects, and the encryptor throws the wrong-state error on any later call

### Requirement: Node.js cryptainer files
A separate entry point for Node.js-compatible runtimes SHALL create a cryptainer file, and its payload file when offloaded, in a given directory from a given basename.

#### Scenario: Files created
- **WHEN** the helper encrypts an offloaded payload into a directory
- **THEN** a cryptainer file and a payload file are created there

### Requirement: File naming
The helper SHALL follow the naming rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification: a trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file, or `.flightbox` for the flightbox layout.

#### Scenario: Suffix stripped
- **WHEN** the basename is `Report.CRYPT.json`
- **THEN** the file is named `Report` followed by the lowercase suffix of the chosen format

#### Scenario: Flightbox suffix stripped
- **WHEN** the basename is `Report.FLIGHTBOX` and the layout is the flightbox file
- **THEN** the file is named `Report.flightbox`

### Requirement: File writing order
The payload file SHALL be complete and flushed to storage before the cryptainer file is created.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload file offloaded in WA-CBOR with the basename `Clip.CRYPT`
- **THEN** it writes `Clip.crypt.cbor.payload` then `Clip.crypt.cbor`, and wacryptolib decrypts them

### Requirement: File safety
Existing files SHALL never be overwritten. On any failure, the files the helper created SHALL be deleted, and the error thrown.

#### Scenario: No partial files
- **WHEN** reading the payload source fails midway through an offloaded encryption with the helper
- **THEN** the error is thrown, and neither the payload file nor the cryptainer file exists afterwards

#### Scenario: Existing output refused
- **WHEN** the cryptainer file to be created already exists
- **THEN** the helper throws before encrypting anything, and leaves the existing file unchanged

### Requirement: Package layout
The package SHALL be one ES module build, the same files for every runtime, with:
- TypeScript declarations;
- the WebAssembly module as a separate `.wasm` file, also exported under its own package subpath for integrators who serve it themselves;
- package export conditions selecting, for Node.js-compatible runtimes, a loader that reads the file from disk.

#### Scenario: Files of the package
- **WHEN** the package is built
- **THEN** it holds ES modules, declarations, a separate `.wasm` file exported under its own subpath, and export conditions selecting the disk loader for Node.js-compatible runtimes

### Requirement: No runtime dependency and no Node.js imports in browsers
The package SHALL have no runtime npm dependency. Its main entry point, as resolved for browsers, SHALL NOT import Node.js built-in modules, so that bundlers targeting browsers need no polyfill nor configuration beyond serving the `.wasm` file.

#### Scenario: Bundled page
- **WHEN** a sample page importing the package is built with the bundler used by the browser tests, without plugins, and opened in a browser
- **THEN** the bundle contains no Node.js built-in module, the `.wasm` file is emitted as an asset, and the page creates a cryptainer

#### Scenario: No runtime dependency
- **WHEN** the package's manifest is read
- **THEN** it declares no `dependencies` and no `peerDependencies`

### Requirement: Licence and publication guard
The package licence SHALL be GPL-2.0-or-later, and it SHALL be marked private, so that it cannot be published by accident.

#### Scenario: Private package
- **WHEN** the package manifest is read
- **THEN** its licence is GPL-2.0-or-later and it is marked private

### Requirement: Supported runtimes and page requirements
The package SHALL support, and its tests SHALL run on:
- Node.js 22 and 26;
- the current stable Deno and Bun;
- the current Chromium, Firefox and WebKit engines.

#### Scenario: Test runtimes
- **WHEN** the tests are run
- **THEN** they run on Node.js 22 and 26, Deno, Bun, Chromium, Firefox and WebKit

### Requirement: Documented browser requirements
The documentation SHALL also state minimum browser versions derived from the WebAssembly features the module uses. It SHALL state that a page with a content security policy restricting scripts needs `'wasm-unsafe-eval'` in `script-src`.

#### Scenario: Strict content security policy
- **WHEN** a test page served with `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'` initializes the package and creates a cryptainer, in each browser engine
- **THEN** it succeeds, and the same page served without `'wasm-unsafe-eval'` fails at initialization with the package's internal error, whose `cause` is the engine's compilation error

### Requirement: MIME type of the WebAssembly file
The documentation SHALL state that the `.wasm` file should be served as `application/wasm` for streaming compilation. Where the server does not, initialization SHALL still succeed through a non-streaming fallback.

#### Scenario: Wrong MIME type
- **WHEN** the `.wasm` file is served as `application/octet-stream`
- **THEN** initialization still succeeds

### Requirement: Recorded size
The build SHALL record, in the package README, the size of the release `.wasm` file, raw and compressed with gzip and Brotli, and the size of the JavaScript files. A check SHALL fail when the raw `.wasm` size exceeds the recorded size by more than 10 %, until the record is updated in the same change.

#### Scenario: Size regression
- **WHEN** a change makes the release `.wasm` file 15 % larger than the recorded size
- **THEN** the size check fails, giving both sizes

### Requirement: TypeScript test suite and runtimes
The package SHALL have one test suite. It SHALL run in full under Node.js and in the three browser engines. Its parts that use no Node.js-only API SHALL also run under Deno and Bun, and the golden parity cases SHALL run in every runtime.

#### Scenario: One suite
- **WHEN** the tests are run in each runtime
- **THEN** the same suite runs, minus the Node.js-only parts under Deno and Bun

### Requirement: Behaviours covered by the TypeScript tests
The suite SHALL cover:
- the API, the errors with their categories, status names and locations, the lifecycle and failed state, and instance termination;
- argument types, metadata conversion, limits and options, and the Web Streams adapter;
- the Node.js file helper, in Node.js-compatible runtimes only.

#### Scenario: Coverage list
- **WHEN** the suite is listed
- **THEN** it holds tests for each behaviour above

### Requirement: Golden parity and decryption checks
The suite SHALL cover the golden parity cases reproduced through the TypeScript API in every runtime and engine, and the writing of cryptainers that a pytest check then decrypts with wacryptolib.

#### Scenario: Golden cases from TypeScript
- **WHEN** the golden parity cases are run through the TypeScript API of a test build, under each runtime and in each browser engine
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Decryption of TypeScript outputs
- **WHEN** the Node.js test run writes cryptainers created with platform randomness from corpus-derived profiles, in each document format, inline and offloaded, and the pytest check runs over them
- **THEN** wacryptolib validates and decrypts each one to its recorded payload

### Requirement: TypeScript flightbox file encryptor
`createFlightboxFile` SHALL return an encryptor whose `flightboxFileHead` holds the label and head bytes. Its chunk calls SHALL return the bytes of at most one chunk, possibly empty. Its finished cryptainer SHALL hold `remainingFileBytes`, the bytes of the last chunk and the tail, besides the `document`.

#### Scenario: File assembled by the caller
- **WHEN** a program writes `flightboxFileHead`, then the bytes returned by each chunk call, then `remainingFileBytes`, into one file
- **THEN** wacryptolib loads the file with no finding, and decrypts it to the payload

### Requirement: Web Streams adapter for flightbox files
The Web Streams adapter SHALL offer the flightbox layout, its readable side giving the bytes of the file in order, the head first. The documentation SHALL state that the adapter commits nothing, and that a consumer which needs durability commits after the head and after the end of the stream.

#### Scenario: Stream piped to a file
- **WHEN** a payload stream is piped through the adapter in the flightbox layout into a file
- **THEN** the file is a flightbox file that wacryptolib loads with no finding

### Requirement: Node.js flightbox files
The Node.js helper SHALL write the flightbox layout by the rules of `flightbox-file-format`. It writes `<basename>.flightbox~`, syncs it after the head and after the tail, and renames it to `<basename>.flightbox` without replacing any file. It deletes the temporary file on any failure.

#### Scenario: Flightbox file created
- **WHEN** the helper encrypts a payload in the flightbox layout with the basename `Clip.CRYPT`
- **THEN** the directory holds `Clip.flightbox` and no other new file, and wacryptolib decrypts it

#### Scenario: Source failing midway
- **WHEN** reading the payload source fails midway through a flightbox encryption with the helper
- **THEN** the error is thrown, and neither `Clip.flightbox` nor `Clip.flightbox~` exists afterwards

### Requirement: Golden flightbox cases in TypeScript
The TypeScript tests SHALL replay the flightbox golden parity cases byte for byte, under the test-only deterministic generator.

#### Scenario: Golden flightbox replay
- **WHEN** the TypeScript test suite runs the golden parity cases
- **THEN** every flightbox case gives the expected file bytes

### Requirement: Node.js helper file names
The Node.js helper SHALL name its files as the exported name functions name them for the basename it is given: one trailing `.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` is removed after the NFC conversion, and never a second one. It SHALL check that what is left is a file name, and SHALL build the file names from that same string.

#### Scenario: Two typed suffixes, cryptainer layouts
- **WHEN** the helper encrypts with the basename `clip.crypt.json.crypt`, inline in Extended JSON, then offloaded in WA-CBOR
- **THEN** it writes `clip.crypt.json.crypt.json`, then `clip.crypt.json.crypt.cbor` and `clip.crypt.json.crypt.cbor.payload`, the names that the name function gives for that basename

#### Scenario: Two typed suffixes, flightbox layout
- **WHEN** the helper encrypts with the basename `clip.crypt.crypt` in the flightbox layout
- **THEN** it writes `clip.crypt.flightbox`, the name that the flightbox name function gives for that basename

#### Scenario: Stem left after one suffix
- **WHEN** the helper encrypts inline with the basename `.crypt.crypt`
- **THEN** it writes `.crypt.crypt.json`, and no file named `.crypt.json`

### Requirement: Colons in Node.js basenames on Windows
On Windows, the Node.js helper SHALL refuse a basename that still holds `:` after the NFC conversion and the removal of a typed suffix, with the invalid-argument error at `basename`, before creating any file, so that it never writes an NTFS alternate data stream. On other systems, such a basename SHALL be used as given.

#### Scenario: Colon on Windows
- **WHEN** the helper is called on Windows with the basename `x:stream`, in each layout
- **THEN** it throws the invalid-argument error at `basename`, and the output directory stays empty

#### Scenario: Colon on POSIX systems
- **WHEN** the helper is called on Linux with the basename `rec_20:43`, inline
- **THEN** it writes `rec_20:43.crypt.json`
