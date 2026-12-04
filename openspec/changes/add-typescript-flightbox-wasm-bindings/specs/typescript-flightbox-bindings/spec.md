## Purpose

Lets browser pages, Node.js, Deno and Bun programs create Witness Angel cryptainers from TypeScript or JavaScript, through a typed API over the WebAssembly build of the Rust flightbox encryptor, shipped as one ES module package with no runtime dependency.

## ADDED Requirements

### Requirement: Module instantiation
The package SHALL provide an asynchronous initialization function. It SHALL:
- locate the WebAssembly file shipped beside the package's modules;
- or take it from the caller, as bytes, a URL, a fetch `Response` or a compiled `WebAssembly.Module`.

It SHALL also provide a synchronous initialization from bytes or a compiled `WebAssembly.Module`. Initialization SHALL be idempotent within one JavaScript realm. A failure to fetch, compile or instantiate the module SHALL be thrown as the internal error, with the original error as `cause`, and SHALL leave a later initialization call free to retry. Every other function of the package SHALL fail with the wrong-state error before initialization. Importing the package SHALL NOT start any network or file access, nor require top-level `await` from the importer.

#### Scenario: Default location in a browser
- **WHEN** a page served with the package's files imports the package and awaits the initialization function without arguments
- **THEN** the module is fetched from beside the package's JavaScript, and a profile can then be loaded

#### Scenario: Default location in Node.js
- **WHEN** a Node.js program imports the package from `node_modules` and awaits the initialization function without arguments
- **THEN** the WebAssembly file is read from the package directory without any network access

#### Scenario: Synchronous initialization in a worker
- **WHEN** a Web Worker receives the module's bytes and calls the synchronous initialization with them
- **THEN** the package is usable in that worker without any `await`

### Requirement: TypeScript encryptor API
After initialization, the package SHALL expose:
- a device profile type, loaded from a `Uint8Array`, with optional limits;
- an encryptor created from a profile, optional metadata and options, with either an inline or an offloaded ciphertext;
- a chunk call taking a `Uint8Array` of any length, including zero, and returning a `Uint8Array` of the payload ciphertext bytes it produced, possibly empty;
- finalization returning a plain object that holds:
  - the remaining payload ciphertext;
  - the cryptainer document;
  - its document format;
  - its lowercase cryptainer suffix;
- a one-call helper encrypting a whole `Uint8Array` payload into an inline cryptainer.

These calls SHALL be synchronous. Returned byte arrays SHALL be owned by the caller, backed by their own `ArrayBuffer` and never views into WebAssembly memory. A chunk argument SHALL be read during the call only and never retained. A chunk argument that is not a `Uint8Array` SHALL be rejected with the invalid-argument error, never encrypted as an empty or zeroed chunk.

#### Scenario: Offloaded encryption under Node.js
- **WHEN** a Node.js program loads a corpus-derived profile, creates an offloaded encryptor, feeds a 1 MiB payload in 4096-byte chunks, writes each returned array and then the remaining payload ciphertext to a payload file, and writes the cryptainer to a cryptainer file, in each document format
- **THEN** wacryptolib decrypts the resulting cryptainer and payload file to the original payload

#### Scenario: Views and subclasses
- **WHEN** chunks are given as `Uint8Array` views with non-zero byte offsets, as Node.js `Buffer`s, and as fresh arrays holding the same bytes
- **THEN** exactly the viewed bytes are encrypted, and the outputs are identical

#### Scenario: Wrong chunk type
- **WHEN** a chunk is given as an `ArrayBuffer`, a `DataView`, a `Uint16Array` or a string
- **THEN** the call throws the invalid-argument error and the encryptor enters the failed state

### Requirement: Lifecycle and resource release
Profiles and encryptors SHALL provide an idempotent `close()`, allowed in any state, and `[Symbol.dispose]` where the runtime defines `Symbol.dispose`. Closing an encryptor before finalization SHALL abandon the cryptainer and wipe its secrets. An encryptor SHALL be finalized at most once. After finalization, after a failed call, or after it is closed, every operation on it SHALL throw the wrong-state error and return no bytes. Closing a profile SHALL NOT affect encryptors already created from it. Objects that the caller drops without closing SHALL be released and wiped when the garbage collector reclaims them, where the runtime supports finalization registries.

#### Scenario: Chunk after finalization
- **WHEN** a chunk is submitted to an encryptor already finalized
- **THEN** the call throws the wrong-state error

#### Scenario: Scoped disposal
- **WHEN** an encryptor is declared with `using` in a runtime defining `Symbol.dispose`, fed one chunk, and its scope is left without finalization
- **THEN** the encryptor is closed, and a later call on a retained reference throws the wrong-state error

#### Scenario: Profile closed first
- **WHEN** a profile is closed after an encryptor was created from it, and the encryptor is then fed and finalized
- **THEN** the cryptainer is valid

### Requirement: TypeScript errors
Every error of the package SHALL be thrown as an instance of one exported error class extending `Error`. Each SHALL expose:
- its category as a string named after the status name without its prefix (e.g. `MISSING_PUBLIC_KEY`);
- the full status name (e.g. `WA_STATUS_MISSING_PUBLIC_KEY`);
- the description of the Rust library;
- the error location, empty when there is none.

The TypeScript declarations SHALL type the category as a union of the 17 category names. A JavaScript exception from the runtime during a call SHALL be wrapped in the internal error or the out-of-memory error, the original being kept as `cause`. Examples are a `RangeError` when allocating a returned array, or a failing random generator.

#### Scenario: Catching one category
- **WHEN** a profile with a cryptoconf holding a signature conf is loaded
- **THEN** the error thrown is an instance of the package's error class, its category is `UNSUPPORTED_SIGNATURE`, and its status name is `WA_STATUS_UNSUPPORTED_SIGNATURE`

#### Scenario: Error location
- **WHEN** a profile whose second key cipher layer of the first payload layer references a trustee without a public key entry is loaded
- **THEN** the error's location is `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`

### Requirement: Instance termination
When a WebAssembly trap occurs during a call (a panic, an allocation failure inside the Rust library, a stack overflow), the package SHALL:
- throw the internal error, marked as a terminated instance, with the trap as `cause`;
- refuse every later call on every object of that instance, and every new profile load in that realm, with the same marked internal error, without re-entering WebAssembly.

The documentation SHALL state that recovery requires a new realm, such as a new worker, and SHALL NOT claim any in-place recovery.

#### Scenario: Trap during a chunk
- **WHEN** a test build triggers a trap inside a chunk call
- **THEN** the call throws the internal error marked as terminated, and a following chunk call on another encryptor, and a following profile load, throw the same marked error without calling into WebAssembly

### Requirement: Metadata as JavaScript values
The caller SHALL be able to give metadata as a JavaScript value tree, as WA-CBOR bytes in a separate option, or not at all. Giving both forms SHALL be the invalid-argument error. A value tree SHALL be built from:
- `null` and booleans;
- `bigint` values in the signed 64-bit range, and `number` values that are safe integers;
- strings that are well-formed UTF-16;
- `Uint8Array` values, as byte strings;
- instances of the package's UUID class;
- arrays without holes;
- maps, given as `Map` objects with string keys or as plain objects (prototype `Object.prototype` or `null`) with their own enumerable string keys.

Key order SHALL NOT affect the output. The conversion SHALL refuse:
- with the unsupported-type error: other numbers (non-integers, unsafe integers, NaN, infinities), `bigint` values outside the signed 64-bit range, `undefined`, functions, symbols, dates and other object types;
- with the invalid-argument error: strings with lone surrogates, arrays with holes, `Map` keys that are not strings, symbol keys;
- with the nesting-too-deep error: trees, including cyclic ones, deeper than the nesting limit.

Each refusal SHALL carry the path of the offending value as its location. The rules of the Rust library SHALL apply to both forms before any random draw: a map at the top, no duplicate keys, no single-key map whose key is an Extended JSON keyword.

#### Scenario: Metadata tree in the cryptainer
- **WHEN** a cryptainer is created with the metadata `{device_id: "fb-07", sequence: 42, counter: 2n ** 40n, session: <UUID>}` and one `RSA_OAEP` layer
- **THEN** wacryptolib reads the same map, with integer and UUID values, from `cryptainer_metadata` and from the decrypted key struct

#### Scenario: Map and object give the same bytes
- **WHEN** the same metadata is given once as a `Map` with keys inserted in reverse order and once as a plain object, under deterministic randomness
- **THEN** the two cryptainers are byte-identical

#### Scenario: Float refused
- **WHEN** the metadata `{ratio: 0.5}` is given
- **THEN** creation throws the unsupported-type error with a location naming `ratio`, before any random draw

#### Scenario: Cyclic tree refused
- **WHEN** a metadata object that contains itself is given
- **THEN** creation throws the nesting-too-deep error

### Requirement: Limits and options as typed objects
Limits SHALL be given as an object with optional fields: key cipher nesting depth, CBOR nesting depth, largest RSA modulus in bits. Options SHALL be given as an object with optional fields: document format (`"json"` or `"cbor"`), processing slice size, ciphertext location (`"inline"` or `"offloaded"`). Omitted fields SHALL take the defaults of the Rust library: 8, 64, 4096, Extended JSON and 4096, and the inline location. A field that is not an integer, or a value outside the ranges of the Rust library, SHALL be rejected with the invalid-argument error before any profile is loaded or any random draw.

#### Scenario: Defaults
- **WHEN** a profile is loaded and an encryptor created without limits nor options
- **THEN** they behave as with 8, 64, 4096 bits, Extended JSON, 4096-byte slices and an inline ciphertext

#### Scenario: CBOR depth above the format maximum
- **WHEN** limits with a CBOR nesting depth of 65 are given to profile loading
- **THEN** loading throws the invalid-argument error

### Requirement: Web Streams adapter
A separate entry point of the package SHALL turn an offloaded encryptor into a writable and readable pair of streams, usable with `pipeThrough`, from payload chunks to payload ciphertext chunks, with a promise of the finalization result settled when the stream closes. Runtimes without Web Streams SHALL be able to use the main entry point without loading it. An error of the encryptor or of the stream SHALL error the stream, close the encryptor and reject the promise with that error. Aborting or cancelling the stream SHALL close the encryptor.

#### Scenario: Piping a file through the stream
- **WHEN** a 10 MiB readable byte stream is piped through the adapter of an offloaded encryptor into a collecting writable stream
- **THEN** the collected bytes followed by the remaining payload ciphertext of the settled result are the payload ciphertext that wacryptolib decrypts with the result's cryptainer

#### Scenario: Aborted stream
- **WHEN** the writable side is aborted after one chunk
- **THEN** the promise rejects, and the encryptor throws the wrong-state error on any later call

### Requirement: Node.js cryptainer files
A separate entry point for Node.js-compatible runtimes SHALL create a cryptainer file, and its payload file when offloaded, in a given directory from a given basename. It SHALL follow the naming and ordering rules of sections 7.3, 9 and 11.1 (rule 14) of the encryptor specification:
- a trailing `.crypt`, `.crypt.json` or `.crypt.cbor` suffix of the basename, in any letter case, is stripped, and the lowercase suffix of the chosen format is appended, with `.payload` after it for the payload file;
- existing files are never overwritten;
- the payload file is complete and flushed to storage before the cryptainer file is created;
- on any failure, the files the helper created are deleted, and the error is thrown.

#### Scenario: Files written in order
- **WHEN** the helper encrypts a payload file offloaded in WA-CBOR with the basename `Clip.CRYPT`
- **THEN** it writes `Clip.crypt.cbor.payload` then `Clip.crypt.cbor`, and wacryptolib decrypts them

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

It SHALL have no runtime npm dependency. Its main entry point, as resolved for browsers, SHALL NOT import Node.js built-in modules, so that bundlers targeting browsers need no polyfill nor configuration beyond serving the `.wasm` file. Its licence SHALL be GPL-2.0-or-later, and it SHALL be marked private, so that it cannot be published by accident.

#### Scenario: Bundled page
- **WHEN** a sample page importing the package is built with the bundler used by the browser tests, without plugins, and opened in a browser
- **THEN** the bundle contains no Node.js built-in module, the `.wasm` file is emitted as an asset, and the page creates a cryptainer

#### Scenario: No runtime dependency
- **WHEN** the package's manifest is read
- **THEN** it declares no `dependencies` and no `peerDependencies`

### Requirement: Supported runtimes and page requirements
The package SHALL support, and its tests SHALL run on:
- Node.js 22 and 26;
- the current stable Deno and Bun;
- the current Chromium, Firefox and WebKit engines.

The documentation SHALL also state minimum browser versions derived from the WebAssembly features the module uses. It SHALL state that a page with a content security policy restricting scripts needs `'wasm-unsafe-eval'` in `script-src`, and that the `.wasm` file should be served as `application/wasm` for streaming compilation. Where the server does not, initialization SHALL still succeed through a non-streaming fallback.

#### Scenario: Strict content security policy
- **WHEN** a test page served with `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'` initializes the package and creates a cryptainer, in each browser engine
- **THEN** it succeeds, and the same page served without `'wasm-unsafe-eval'` fails at initialization with the package's internal error, whose `cause` is the engine's compilation error

#### Scenario: Wrong MIME type
- **WHEN** the `.wasm` file is served as `application/octet-stream`
- **THEN** initialization still succeeds

### Requirement: Recorded size
The build SHALL record, in the package README, the size of the release `.wasm` file, raw and compressed with gzip and Brotli, and the size of the JavaScript files. A check SHALL fail when the raw `.wasm` size exceeds the recorded size by more than 10 %, until the record is updated in the same change.

#### Scenario: Size regression
- **WHEN** a change makes the release `.wasm` file 15 % larger than the recorded size
- **THEN** the size check fails, giving both sizes

### Requirement: TypeScript tests
The package SHALL have one test suite. It SHALL run in full under Node.js and in the three browser engines. Its parts that use no Node.js-only API SHALL also run under Deno and Bun, and the golden parity cases SHALL run in every runtime. It SHALL cover:
- the API, the errors with their categories, status names and locations, the lifecycle and failed state, and instance termination;
- argument types, metadata conversion, limits and options, and the Web Streams adapter;
- the Node.js file helper, in Node.js-compatible runtimes only;
- the golden parity cases reproduced through the TypeScript API in every runtime and engine;
- the writing of cryptainers that a pytest check then decrypts with wacryptolib.

#### Scenario: Golden cases from TypeScript
- **WHEN** the golden parity cases are run through the TypeScript API of a test build, under each runtime and in each browser engine
- **THEN** every cryptainer and payload ciphertext equals the golden bytes

#### Scenario: Decryption of TypeScript outputs
- **WHEN** the Node.js test run writes cryptainers created with platform randomness from corpus-derived profiles, in each document format, inline and offloaded, and the pytest check runs over them
- **THEN** wacryptolib validates and decrypts each one to its recorded payload
