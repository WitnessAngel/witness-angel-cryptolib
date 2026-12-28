# Witness Angel flightbox encryptor for TypeScript

`@witnessangel/flightbox-wasm` creates Witness Angel cryptainers in browsers, Workers, Node.js, Deno and Bun. It is
the Rust flightbox library of `ports/reimplementations/rust/` and its pure-Rust RustCrypto backend, compiled to one
WebAssembly module, with a TypeScript API. There is no other copy of the algorithm: the module gives the bytes of
the Rust library, which the tests check against the shared golden cases of `ports/bindings/golden_parity_cases/` in
every runtime and engine, and its cryptainers are decrypted by wacryptolib.

It has the feature set of the Rust library: steps 1 to 3 of the encryptor specification from a WA-CBOR device
profile, all payload ciphers (`AES_CBC`, `AES_EAX`, `CHACHA20_POLY1305`) and asymmetric ciphers (`RSA_OAEP`,
`ECIES_X25519`, `ML_KEM_768`), Shamir shared secrets, nested layers, inline or offloaded payloads or flightbox files,
fed by chunks of any size, and both document formats (Extended JSON and WA-CBOR), always compiled in. Like the
Rust library, it refuses cryptoconfs with signatures. Device profiles are exported from a cryptoconf and a keystore
pool by `scripts/flightbox/export_device_profile.py`
(`docs/flightbox_specifications/flightbox_device_profile_specification.md`).

The package has no runtime dependency. It is private and not published to a registry.

## Installation from the repository

Build it, then install the packed tarball into your project:

```sh
bash ports/bindings/typescript/build_and_test_typescript_bindings.sh --build-only
cd ports/bindings/typescript && npm pack --ignore-scripts      # -> witnessangel-flightbox-wasm-0.1.0.tgz
cd /path/to/your/project && npm install /path/to/witnessangel-flightbox-wasm-0.1.0.tgz
```

The build needs Rust through `rustup` (1.96.1 with `wasm32-unknown-unknown`, from `rust/rust-toolchain.toml`),
`wasm-bindgen-cli` 0.2.130 (`cargo install --locked wasm-bindgen-cli --version 0.2.130`), Node.js 22 or later, and
Binaryen `version_133`, which the script downloads and checks against its SHA-256 unless `WA_BINARYEN_DIR` names
an unpacked copy. The package then holds `dist/`: the ES modules with their `.d.ts` files, the glue
`wa_flightbox_wasm.js`, and the module `wa_flightbox_wasm_bg.wasm` beside it.

Entry points:

| Import | Contents |
|---|---|
| `@witnessangel/flightbox-wasm` | the API; the `node` condition (Node.js, Deno, Bun) reads the `.wasm` file from disk, the `default` one (browsers, bundlers) fetches it and imports no Node.js built-in module |
| `@witnessangel/flightbox-wasm/web-streams` | `createEncryptionStream`, the Web Streams adapter |
| `@witnessangel/flightbox-wasm/node` | `encryptToFiles`, cryptainer files for Node.js-compatible runtimes |
| `@witnessangel/flightbox-wasm/wasm` | the `.wasm` file itself, for bundlers or servers that serve it |

## Initialization

`initFlightbox(source?)` compiles and instantiates the module, once per realm (page, Worker or process). Calling
it again returns the same promise, unless that promise rejected, in which case it retries. Every other call is
synchronous, and a call before initialization gives the `WRONG_STATE` kind. Without `source`, browsers fetch
`wa_flightbox_wasm_bg.wasm` beside the package's modules, and Node.js, Deno and Bun read it from disk. `source` may
also be a URL or string, a `Response`, the bytes, or a compiled `WebAssembly.Module`. Any failure to fetch, compile
or instantiate rejects with the `INTERNAL_ERROR` kind, the engine's error being its `cause`.
`initFlightboxSync(bytesOrModule)` does the same synchronously, for Workers.

In a page built by a bundler (copied from `tests/browser_pages/vite_sample/main.js`, which the tests build with
Vite and run in Chromium, Firefox and WebKit):

```js
import { DeviceProfile, encryptPayloadInOneCall, initFlightbox } from "@witnessangel/flightbox-wasm";

async function encryptSample() {
    await initFlightbox();
    const response = await fetch(new URL("./profile.cbor", document.baseURI));
    const profile = DeviceProfile.load(new Uint8Array(await response.arrayBuffer()));
    try {
        const payload = new TextEncoder().encode("A recording made in a browser.");
        return encryptPayloadInOneCall(profile, payload, undefined, { documentFormat: "cbor" });
    } finally {
        profile.close();
    }
}
```

Vite emits the `.wasm` file as an asset, from the package's `new URL("./wa_flightbox_wasm_bg.wasm",
import.meta.url)`. webpack 5 and other bundlers that handle this pattern should do the same, but only Vite is
tested.

In Node.js, Deno and Bun, `await initFlightbox()` reads the file. Deno and Bun take the package's `node` condition
like Node.js, which the tests check in both. Deno needs `--allow-read` for the file.

### In a dedicated Worker

The calls are synchronous: a large chunk blocks its thread while it is encrypted. A page that must stay responsive
runs the package in a dedicated Worker, which is also the boundary that contains a trap (see "Errors") and the
realm caveats of "Secret hygiene and side channels". This Worker is copied from `tests/browser/flightbox_worker.ts`,
which the tests run in each browser engine (its import names the test build there):

```ts
import {
    CryptainerEncryptor,
    DeviceProfile,
    FlightboxError,
    initFlightboxSync,
    type EncryptorOptions,
} from "@witnessangel/flightbox-wasm";

type Request =
    | { type: "start"; moduleBytes: ArrayBuffer; profileBytes: ArrayBuffer; options: EncryptorOptions }
    | { type: "chunk"; chunk: ArrayBuffer }
    | { type: "finalize" };

let encryptor: CryptainerEncryptor | undefined;

function handle(request: Request): void {
    switch (request.type) {
        case "start": {
            initFlightboxSync(request.moduleBytes);
            const profile = DeviceProfile.load(new Uint8Array(request.profileBytes));
            encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, request.options);
            profile.close();
            postMessage({ type: "started" });
            break;
        }
        case "chunk": {
            const ciphertext = encryptor!.encryptChunk(new Uint8Array(request.chunk));
            postMessage({ type: "ciphertext", ciphertext }, { transfer: [ciphertext.buffer] });
            break;
        }
        case "finalize": {
            const finished = encryptor!.finalizeCryptainer();
            encryptor!.close();
            encryptor = undefined;
            postMessage(
                { type: "finished", finished },
                { transfer: [finished.document.buffer, finished.remainingPayloadCiphertext.buffer] },
            );
            break;
        }
    }
}

addEventListener("message", (event: MessageEvent<Request>) => {
    try {
        handle(event.data);
    } catch (error) {
        encryptor?.close();
        encryptor = undefined;
        const kind = error instanceof FlightboxError ? error.kind : "INTERNAL_ERROR";
        postMessage({ type: "error", kind, message: String(error) });
    }
});
```

The page sends the module's bytes (from `@witnessangel/flightbox-wasm/wasm`) and the profile in the `start`
message, then each chunk with its buffer transferred (`worker.postMessage({ type: "chunk", chunk }, [chunk])`), and
receives the ciphertext the same way (`tests/browser/worker.test.ts`).

## API

The samples of this section are run by `tests/node/readme_examples.test.ts`, which also checks that they are the
same text.

### Device profiles and encryptors

`DeviceProfile.load(bytes, limits?)` decodes and validates a device profile completely, before any random draw.
`limits` (an `EncryptorLimits`, whose defaults are `DEFAULT_ENCRYPTOR_LIMITS`) are `maxKeyCipherNestingDepth` (1 to
64, default 8), `maxCborNestingDepth` (8 to 64, default 64) and `maxRsaModulusBits` (2048 to 8192 in steps of 8,
default 4096); `profile.limits` gives them back. A cryptainer is started by
`CryptainerEncryptor.createInline(profile, metadata?, options?)`, whose payload ciphertext goes into the cryptainer,
or by `CryptainerEncryptor.createOffloaded(profile, metadata?, options?)`, whose payload ciphertext is returned
chunk by chunk, for a `.payload` file, or by `CryptainerEncryptor.createFlightboxFile(profile, metadata?, options?)`,
whose output is a single `.flightbox` file (see "Flightbox files"). `metadata` is a `CryptainerMetadata` (see
"Metadata"), and the options are:

| Option | Values | Default |
|---|---|---|
| `documentFormat` | `"json"` (Extended JSON) or `"cbor"` (WA-CBOR), for the cryptainer and its key ciphertexts; only `"cbor"` for a flightbox file | `"json"`, `"cbor"` for a flightbox file |
| `payloadProcessingSliceSize` | a multiple of 16, at least 16 | 4096 |

The arguments are checked in that order: the profile, the metadata, then the options. The options
`ciphertextLocation`, `metadata` and `metadataCbor` of earlier versions are refused with `INVALID_ARGUMENT`, as is
`documentFormat: "json"` for a flightbox file. The getters `documentFormat`, `isOffloaded` (true for a flightbox file
too) and `isFlightboxFile` tell how an encryptor was created.

Each call returns what it produced: `encryptChunk(chunk)` returns the payload ciphertext of that chunk as a new
`Uint8Array` (always empty for an inline cryptainer, and possibly empty for a small chunk, since a cipher holds back
at most one block), and `finalizeCryptainer()` returns a `FinishedCryptainer`: the rest of the payload ciphertext
(`remainingPayloadCiphertext`), the cryptainer `document`, its `documentFormat`, its `cryptainerSuffix`, and
`remainingFileBytes`, `null` except for a flightbox file. A chunk
may be any `Uint8Array`, including a view into a larger buffer or a Node.js `Buffer`, of any size including 0; the
output does not depend on how the payload is split.

<!-- example: chunked -->
```ts
import { readFile } from "node:fs/promises";
import { CryptainerEncryptor, DeviceProfile, OFFLOADED_PAYLOAD_SUFFIX, initFlightbox } from "@witnessangel/flightbox-wasm";
await initFlightbox();
const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
const encryptor = CryptainerEncryptor.createOffloaded(profile, undefined, { documentFormat: "cbor" });
profile.close(); // the encryptor keeps what it needs

const payloadCiphertext: Uint8Array[] = [];
for (const chunk of chunks) {
    payloadCiphertext.push(encryptor.encryptChunk(chunk)); // may be empty, never held back beyond a block
}
const finished = encryptor.finalizeCryptainer();
encryptor.close();
payloadCiphertext.push(finished.remainingPayloadCiphertext);

const cryptainerName = "recording" + finished.cryptainerSuffix; // "recording.crypt.cbor"
const payloadName = cryptainerName + OFFLOADED_PAYLOAD_SUFFIX; // "recording.crypt.cbor.payload"
```

`encryptPayloadInOneCall(profile, payload, metadata?, options?)` returns the document of an inline cryptainer in
one call.

### Flightbox files

A flightbox file (`.flightbox`) holds a whole cryptainer, its payload ciphertext included, in a form that stays
readable when the recording is interrupted: a 12-byte label, a head document with the wrapped keys (`STARTED`), one
item per chunk call, and a tail document (`FINISHED`), the offloaded WA-CBOR cryptainer of the same encryption. Its
documents are WA-CBOR only. `CryptainerEncryptor.createFlightboxFile` gives an encryptor whose bytes the caller writes
in order into one file:

1. `flightboxFileHead`, the label and the head, available at once and in every state (a new array on each read,
   `null` for the other layouts); then the caller **commits** the file to its storage device (`FileHandle.sync()`),
   before the first chunk call;
2. the output of each `encryptChunk(chunk)` call: the bytes of at most one chunk item, possibly empty;
3. `remainingFileBytes` of `finalizeCryptainer()`, the last chunk item and the tail (the `document` of the result
   is the tail alone, and `remainingPayloadCiphertext` is empty); then the caller commits the file again.

The module commits nothing: those two commit points are the caller's. Until the second commit, the file is written
under its final name followed by `TEMPORARY_FILE_SUFFIX` (`"~"`), then renamed. `flightboxFileName(basename)` gives
the final name (the basename normalized, then `FLIGHTBOX_FILE_SUFFIX`, `".flightbox"`). wacryptolib reads the file,
finished or interrupted, with `read_flightbox_file` and `load_cryptainer_from_filesystem`.

<!-- example: flightbox -->
```ts
import { open, readFile, rename } from "node:fs/promises";
import { join } from "node:path";
import { CryptainerEncryptor, DeviceProfile, TEMPORARY_FILE_SUFFIX, flightboxFileName } from "@witnessangel/flightbox-wasm";
import { initFlightbox } from "@witnessangel/flightbox-wasm";
await initFlightbox();
const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
const encryptor = CryptainerEncryptor.createFlightboxFile(profile); // WA-CBOR documents
profile.close();

const flightboxPath = join(outputDirectory, flightboxFileName("recording")); // ".../recording.flightbox"
const file = await open(flightboxPath + TEMPORARY_FILE_SUFFIX, "wx");
try {
    await file.write(encryptor.flightboxFileHead!);
    await file.sync(); // first commit: the wrapped keys are on the storage device
    for (const chunk of chunks) {
        await file.write(encryptor.encryptChunk(chunk)); // one chunk item, or nothing
    }
    const finished = encryptor.finalizeCryptainer();
    await file.write(finished.remainingFileBytes!); // the last chunk item and the tail
    await file.sync(); // second commit: the file is finished
} finally {
    encryptor.close();
    await file.close();
}
await rename(flightboxPath + TEMPORARY_FILE_SUFFIX, flightboxPath); // replaces an existing file, unlike encryptToFiles
```

`FLIGHTBOX_VERSION` is the package's version, and `getBuildInformation()` describes the build: `implementation`
(`"typescript"`), `version`, `nativeLibraryVersion` (the Rust library compiled into the module), `backend`,
`documentFormats` and `testSupport` (true only in the test build).

**Lifecycle.** `close()` releases a profile or an encryptor, wiping its secrets; it is idempotent. Where
`Symbol.dispose` exists (Node.js 24, Chrome 125, Firefox 141, Safari 27.3 and later), both are disposable with
`using`. After `finalizeCryptainer()`, `close()` or any error, an encryptor refuses further calls with the
`WRONG_STATE` kind; `close()` after `finalizeCryptainer()` releases its object at once. Objects that are never
closed are released and wiped by the garbage collector, at a time of its choosing.

### Streams and files

`createEncryptionStream(encryptor)` turns an offloaded encryptor into a writable and readable pair, usable with
`pipeThrough`, from payload chunks to payload ciphertext chunks, with a promise of the finalization result. It owns
the encryptor: it closes it at the end, and when either side errors, is aborted or is cancelled, which also rejects
the promise. Given a flightbox file encryptor, its readable side gives the bytes of the whole file in order: the head
first, then the chunk items, then the remaining file bytes. **The adapter commits nothing** (browsers have no
`fsync()`, except through the synchronous access handles of the origin private file system): a consumer that needs
the file to survive a power loss commits it after the head and after the end of the stream, under a `~` name until
then, as `encryptToFiles` does.

<!-- example: streams -->
```ts
import { CryptainerEncryptor, DeviceProfile, initFlightbox } from "@witnessangel/flightbox-wasm";
import { createEncryptionStream } from "@witnessangel/flightbox-wasm/web-streams";
await initFlightbox();
const profile = DeviceProfile.load(profileBytes);
const { stream, result } = createEncryptionStream(
    CryptainerEncryptor.createOffloaded(profile),
);
profile.close();
await source.pipeThrough(stream).pipeTo(destination); // payload ciphertext chunks to the destination
const { document, cryptainerSuffix } = await result; // the adapter has closed the encryptor
```

`encryptToFiles` writes the files of the `layout` it is given, as the Rust command-line tool does: a cryptainer file
for `"inline"` (the default), with its payload file for `"offloaded"`, or a single flightbox file for
`"flightboxFile"`. The basename is converted to Unicode NFC (CLI specification section 2.5), loses one trailing
`.crypt`, `.crypt.json`, `.crypt.cbor` or `.flightbox` in any letter case, only ASCII letters being folded, and
never a second one (`clip.crypt.json.crypt` gives `clip.crypt.json.crypt.json`, and `clip.crypt.crypt` gives
`clip.crypt.flightbox`), and gets the lowercase suffix of the layout and format, in the directory given as it is
(`normalizeCryptainerBasename`, `cryptainerFileName` and `flightboxFileName`, also exported by the main entry point,
give these names); existing files are refused before anything is encrypted, and never overwritten; the payload file
is written and synced before the cryptainer file is created; on any error, the files it created are deleted. The
payload is `inputPath`, or `input`, an iterable or async iterable of chunks; `metadata` and `options` are those of
the encryptor. The `offloaded` parameter of earlier versions is refused with `INVALID_ARGUMENT`.

For a flightbox file, `encryptToFiles` refuses an existing `<basename>.flightbox` or `<basename>.flightbox~` before
encrypting anything; after creating the encryptor, it creates `<basename>.flightbox~` exclusively, writes the head
and syncs the file before reading the first chunk, writes the chunk items, then the remaining file bytes, and syncs
the file again; it then renames it to `<basename>.flightbox` without replacing any file (a hard link to the final
name, then the removal of the `~` name; where hard links are not available, a check that the final name is free,
then a rename), and syncs the directory (except on Windows). A final file that appears during the recording is
refused with `EEXIST`, and left unchanged. On any failure, its own file, under either name, is deleted. The result
names the flightbox file as `cryptainerPath`, with a `null` `payloadPath`.

<!-- example: files -->
```ts
import { readFile } from "node:fs/promises";
import { DeviceProfile, initFlightbox } from "@witnessangel/flightbox-wasm";
import { encryptToFiles } from "@witnessangel/flightbox-wasm/node";
await initFlightbox();
const profile = DeviceProfile.load(new Uint8Array(await readFile(profilePath)));
try {
    const files = await encryptToFiles({
        profile,
        inputPath,
        outputDirectory,
        basename: "recording.bin",
        layout: "offloaded",
        options: { documentFormat: "cbor" },
    });
    console.log(files.cryptainerPath, files.payloadPath); // .../recording.bin.crypt.cbor and its .payload
} finally {
    profile.close();
}
```

A file that exists or cannot be created, written or synced gives the `SINK_WRITE_FAILURE` kind, with the file
system error as `cause` (code `EEXIST` for an existing file); a payload that cannot be read gives
`INVALID_ARGUMENT`. A basename left empty, `.` or `..` once its suffix is removed, or holding `/`, `\` or NUL, is
refused with `INVALID_ARGUMENT` at `basename` before any file is created; so is, on Windows, a basename whose stem
holds `:`, since it would name an NTFS alternate data stream of another file (on other systems, `rec_20:43` gives
`rec_20:43.crypt.json`).

### Metadata

Metadata is a map, passed as a `CryptainerMetadata`, made from a tree of JavaScript values by
`CryptainerMetadata.of(tree)` or from WA-CBOR bytes by `CryptainerMetadata.fromWaCbor(bytes)`; both give the same
bytes (`toWaCbor()`), and both check them when the object is made:

| JavaScript | WA-CBOR |
|---|---|
| `Map` with string keys, or a plain object | map, keys sorted canonically |
| array without holes | array |
| `string` without lone surrogates | text string |
| `number`, a safe integer (`-0` is 0) | integer |
| `bigint` in the signed 64-bit range | integer |
| `boolean`, `null` | simple value |
| `Uint8Array` | byte string |
| `FlightboxUuid` (`fromString`, `fromBytes`) | UUID (tag 37) |

<!-- example: metadata -->
```ts
import { CryptainerEncryptor, CryptainerMetadata, FlightboxUuid, type MetadataValue } from "@witnessangel/flightbox-wasm";
const metadata = new Map<string, MetadataValue>([
    ["device_uid", FlightboxUuid.fromString("0f6e3d1a-8b2c-4d5e-9f70-112233445566")],
    ["recorded_at", "2026-11-22T10:00:00Z"], // no date type: text, or an integer
    ["sensors", [{ name: "front", frames: 25 }, { name: "rear", frames: 30 }]],
    ["serial", 2n ** 40n], // safe integers as number, the signed 64-bit range as bigint
    ["thumbnail", new Uint8Array([0x89, 0x50, 0x4e, 0x47])],
]);
const encryptor = CryptainerEncryptor.createInline(profile, CryptainerMetadata.of(metadata));
```

Refused, with the path of the value as the error's `location` (such as `metadata.sensors[2].ratio`):

- numbers that are not safe integers (floats, `NaN`, infinities), bigints beyond 64 bits, `undefined`, functions,
  symbols, and objects other than the above (`Date`, other typed arrays, class instances): `UNSUPPORTED_TYPE`;
- `Map` keys that are not strings, symbol keys, arrays with holes, lone surrogates: `INVALID_ARGUMENT`;
- trees nested beyond 63 levels (the WA-CBOR nesting limit minus one, the top map counting as one), which also
  stops cyclic trees, and, at the creation of an encryptor, metadata nested beyond the profile's
  `maxCborNestingDepth`: `NESTING_TOO_DEEP`;
- a top level that is not a map: `INVALID_PROFILE`; maps that read as Extended JSON keywords (such as
  `{ $uuid: "..." }`): `DECODING_ERROR`.

Key order never matters. A plain object cannot hold a `__proto__` key through a literal: use a `Map` for keys that
come from untrusted input.

## Errors

Every error of the package is a `FlightboxError`, with:

- `kind`: one of the 17 categories below, a string union, so that a `switch` over it is exhaustive;
- `message`: `WA_STATUS_<kind>: <description>`, followed by ` (at <location>)` when there is a location and by
  `: <detail>` when there is a detail, the layout of every implementation;
- `statusName`: `WA_STATUS_<kind>`, the name the C and Rust tools print (section 5.5 of the encryptor
  specification, "Error categories");
- `description`, the library's description of the category, and `location`, where the input is wrong (such as
  `cryptoconf.payload_cipher_layers[0].key_cipher_layers[1]`, `limits.maxCborNestingDepth` or a metadata path), or
  empty;
- `instanceTerminated`, and `cause` for a wrapped JavaScript error.

<!-- example: errors -->
```ts
import { DeviceProfile, FlightboxError } from "@witnessangel/flightbox-wasm";
try {
    DeviceProfile.load(profileBytes).close(); // the whole profile is checked here, before any random draw
} catch (error) {
    if (!(error instanceof FlightboxError)) {
        throw error;
    }
    switch (error.kind) {
        case "MISSING_PUBLIC_KEY":
        case "KEY_CONSTRAINT_VIOLATION":
            // error.statusName is "WA_STATUS_MISSING_PUBLIC_KEY", as the C and Rust tools print it
            reported = `${error.description} at ${error.location}`;
            break;
        default:
            throw error;
    }
}
```

| Kind | Raised for |
|---|---|
| `INVALID_ARGUMENT` | a wrong argument type, an out-of-range limit or option, a removed option, a bad metadata key or string |
| `UNSUPPORTED_FORMAT` | an unknown or missing device profile format |
| `DECODING_ERROR` | bytes that are not well-formed WA-CBOR |
| `INVALID_PROFILE` | a schema violation of the profile, the cryptoconf or the metadata |
| `UNSUPPORTED_TYPE` | a WA-CBOR item or metadata value outside the sub-profile (floats among others) |
| `UNSUPPORTED_FEATURE` | a valid input outside the implemented subset |
| `UNSUPPORTED_SIGNATURE` | a cryptoconf with signatures |
| `UNSUPPORTED_ALGORITHM` | an algorithm that is not built in |
| `MISSING_PUBLIC_KEY` | a key cipher layer for which the profile has no public key |
| `KEY_CONSTRAINT_VIOLATION` | a public key outside its constraints |
| `NESTING_TOO_DEEP` | key cipher layers or metadata beyond the limits |
| `OUT_OF_MEMORY` | linear memory exhausted, for instance by a large inline cryptainer |
| `RANDOMNESS_FAILURE` | `crypto.getRandomValues` failing |
| `CRYPTO_BACKEND_FAILURE` | a failure of the crypto backend |
| `SINK_WRITE_FAILURE` | a file of the `./node` helper that exists or cannot be written |
| `WRONG_STATE` | a call after `finalizeCryptainer()`, `close()` or a failure, or before initialization |
| `INTERNAL_ERROR` | an initialization failure, or a trap of the module |

**Traps.** A bug of the module, or an allocation that cannot fail gracefully, traps: the engine raises a
`WebAssembly.RuntimeError`. The Rust state was then abandoned mid-call, so the package marks its instance
terminated: the call gives `INTERNAL_ERROR` with `instanceTerminated` true and the engine's error as `cause`, and
every later call of the realm is refused the same way (`isFlightboxTerminated()` tells). Recovery means a new
realm, such as a new Worker. The tests feed 10,000 mutated profiles without a trap.

## Pages: content security policy and MIME type

- `script-src` needs `'wasm-unsafe-eval'` to compile the module (`'unsafe-eval'` also works, but allows far more
  and is not advised). Without it, `initFlightbox()` rejects with `INTERNAL_ERROR`, the engine's `CompileError`
  being the `cause`; the tests check both pages in Chromium, Firefox and WebKit.
- Serve the `.wasm` file as `application/wasm`, for streaming compilation. With another type, the glue falls back
  to downloading then compiling, with a console warning; the tests check that it still initializes.
- Serve the package from your own origin, with Subresource Integrity on its scripts where your tooling allows it.

## Runtimes

| Runtime | Supported | Tested |
|---|---|---|
| Node.js | 22 and later | 22.23.5 and 26.13.1 |
| Deno | 2.x | 2.9.8: the shared test files through `tests/harness.ts` (`jsr:@std/testing` and `jsr:@std/expect`, locked by `deno.lock`) |
| Bun | 1.4 | 1.4.5: the shared test files through Bun's own test runner |
| Chrome and Edge | 97 and later (derived) | Chrome for Testing 159 (Playwright 1.65.1) |
| Firefox | 102 and later (derived) | Firefox 159 (Playwright 1.65.1) |
| Safari | 16 and later (derived) | WebKit 27.2 (Playwright 1.65.1) |

The browser minimums are derived from compatibility tables, not tested: they are set by `'wasm-unsafe-eval'`, the
module's WebAssembly features (bulk memory, multi-value, mutable globals, non-trapping float-to-int conversions,
reference types and sign extension) needing Chrome 96, Firefox 79 and Safari 15. The shared test files run
unchanged in Deno and Bun, so no fallback script is used. React Native is not supported (no WebAssembly in Hermes).

## Measured figures

### Sizes

<!-- module-sizes:begin -->

| File | Raw | gzip -9 | Brotli 11 |
| --- | ---: | ---: | ---: |
| `.wasm`, `wasm-opt -Os` (shipped) | 239,475 | 95,935 | 78,274 |
| `.wasm`, `wasm-opt -Oz` (for comparison) | 238,896 | 95,986 | 78,424 |
| glue `wa_flightbox_wasm.js` | 30,975 | 6,168 | 5,435 |

<!-- module-sizes-record {"wasm_os":{"raw":239475,"gzip":95935,"brotli":78274},"wasm_oz":{"raw":238896,"gzip":95986,"brotli":78424},"glue_js":{"raw":30975,"gzip":6168,"brotli":5435}} -->

<!-- module-sizes:end -->

The build fails when the shipped module grows by more than 10 % over this record
(`scripts/module_sizes.mjs check`); `scripts/module_sizes.mjs record` updates it. `-Os` is shipped for the speed
of the software AES.

### Throughput

<!-- throughput:begin -->

Measured on 2026-11-23 by `WA_MEASURE_THROUGHPUT=1` (`tests/throughput/`), on Windows 11 with an AMD Ryzen 7 7700X,
one engine at a time: 64 MiB in 1 MiB chunks through an offloaded encryptor with platform randomness, one payload
layer, after a 4 MiB warm-up. The figures vary by a few MiB/s from run to run.

| Engine | `AES_EAX` | `CHACHA20_POLY1305` |
| --- | ---: | ---: |
| Node.js 26.13.1 | 23.9 MiB/s | 75.7 MiB/s |
| Chromium (Chrome for Testing 159.0.8154.6) | 22.8 MiB/s | 79.1 MiB/s |
| Firefox 159.0 | 16.7 MiB/s | 77.2 MiB/s |
| WebKit 27.2 | 21.3 MiB/s | 88.3 MiB/s |

The software AES of the pure-Rust backend (constant-time fixslicing, no AES instructions in WebAssembly) sets the
`AES_EAX` figure; the design's probe measured about 200 MiB/s for the native library with AES-NI. Through the three
payload layers of the 4 GiB test, Node.js 26 encrypted 2^32 + 17 bytes in 427.5 s, about 9.6 MiB/s.

<!-- throughput:end -->

### Memory

Offloaded, linear memory stays bounded whatever the payload length: after 1 GiB in 64 KiB chunks, and after 1 GiB
in 64 MiB chunks, it was 1,703,936 bytes; the documented bound is 8 MiB, which a test enforces. Inline, the whole
payload ciphertext and the cryptainer document are held in linear memory until `finalizeCryptainer()`, and
linear memory never shrinks: use offloaded cryptainers above a few MiB. When linear memory is exhausted, the call
gives `OUT_OF_MEMORY` rather than a trap (tested under a 64 MiB maximum), and the instance stays usable. Payloads
beyond 4 GiB work: a test encrypts 2^32 + 17 bytes through three payload layers and compares its digests with those
of the native Rust library.

## Secret hygiene and side channels

What holds:

- the Rust library wipes keys, shards, ephemeral keys and key structs on every path, including drop, and that stays
  true in linear memory; the package also wipes its scratch copy of each plaintext piece;
- no secret is returned: only cryptainers and payload ciphertext cross the boundary (a test searches every output
  for every random draw of a run);
- `close()`, and the garbage collection of objects not closed, drop and wipe;
- random bytes never exist outside linear memory: the glue passes `crypto.getRandomValues` a view of linear memory
  itself, not a temporary array.

What does not hold:

- **Freed memory and the stack.** The allocator does not wipe freed blocks, and the module's stack is not wiped
  either. The memory scan test finds random draws of an abandoned run (IVs, ChaCha20 keys and nonces) left in
  linear memory, mostly on the stack by temporaries of the RustCrypto backend, and some in freed blocks; the Rust
  library alone shows the same. This is reported to the library's authors, and the test is kept failing until it is
  fixed there.
- **Memory never shrinks**, and its pages are never returned to the system.
- **The realm.** Any script of the page or Worker that can reach the glue module or its memory can read the whole
  linear memory at any time, and any script of the realm can replace `crypto.getRandomValues`, before or after
  initialization. WebAssembly isolates the module from nothing in its realm. Load the package from your own origin
  with Subresource Integrity, under a content security policy, and preferably in a dedicated Worker, which is the
  boundary.
- **The payload plaintext belongs to the caller**: its `Uint8Array`s, and the copies the runtime makes (streams,
  file reads), are outside the package's control, and the JavaScript garbage collector may keep or move them.

**Side channels.** The Rust crypto crates aim at constant-time code (the `aes` fixslice implementation, the
`chacha20` ARX code, `curve25519-dalek` and `crypto-bigint`), but WebAssembly gives no constant-time guarantee:
the engines' tiers (V8 Liftoff and TurboFan, SpiderMonkey baseline and Ion, JavaScriptCore BBQ and OMG) and
`wasm-opt` may turn branch-free code into branches or variable-time instructions, and shared-core co-tenants
(Spectre-class attacks) are mitigated, if at all, by the browser's site isolation, not by this package. The RSA and
X25519 operations involve only public keys and ephemeral secrets, and the symmetric keys exist only while the
cryptainer is created.

## Licence

The package is GPL-2.0-or-later, like the repository. Facts to weigh before shipping it:

- serving the `.wasm` file and the glue to browsers distributes object code to each visitor, so section 3 of the
  GPL-2.0 applies, and the corresponding source must be offered;
- the FSF considers that code linked in the same program, which arguably includes a page's scripts calling the
  module in one realm, forms a combined work, while others argue that a page and a separately loaded module are
  mere aggregation; this is unsettled, and nothing here takes a position;
- the GPL-2.0 has no network-use clause, so a server-side Node.js service using the package without distributing
  it has no source obligation toward its network users.

## Building and testing

`build_and_test_typescript_bindings.sh` builds and tests everything, on Linux, WSL, macOS or Windows (Git Bash); its
header lists its steps and environment variables. A step whose tool is missing is skipped with a message, unless
`WA_REQUIRE_ALL_STEPS=1`. From the repository root, `tox -e typescript_flightbox` runs it, then the golden cases,
the decryption of the TypeScript outputs by wacryptolib (`ports/bindings/tests/`) and the interoperability tests against
the native and `wasm32-wasip1` builds of the Rust host tools.

On macOS 27.3 arm64 (Apple M1, 2026-12-28), with Rust 1.96.1, wasm-bindgen-cli 0.2.130, `cargo-deny` 0.22.3, the
Binaryen `version_133` that the script fetches, Node.js 26.15.1 and 22.24.0 (`WA_NODE_22`), Deno 2.9.10, Bun 1.4.5
and the browsers of Playwright 1.65.1, `tox -e typescript_flightbox` passes every step, in 494 s: the Rust checks
and tests, the module builds and release checks, tsc and the package checks, Vitest under both Node.js versions, in
Chromium, Firefox and WebKit (495 tests), the page scenarios in the three browsers, Deno and Bun, the WASI host
tools, then the golden cases, the decryption by wacryptolib and the interoperability tests (1512 passed, 75
skipped). On macOS the script gives the browsers a home of their own (`CFFIXED_USER_HOME`, an empty directory of
the build root): Playwright's Firefox reads `~/Library/Application Support/Firefox` even with its own profile, which
macOS 27 does not let it create or read, and it otherwise exits at once with "Could not find profile folder"
(microsoft/playwright#42768), with every Playwright version from 1.63 to 1.67. This run also found that the native
verdicts test still counted 148 device profile samples instead of 150, and that tsc failed on the staged builds
when `WA_BUILD_ROOT` is outside the package; both are fixed.

- **Rust tests** (`rust/`): host-target unit tests, and `wasm-bindgen-test` suites under Node.js (profile verdicts
  against the native library, chunking, randomness, error locations, 10,000 mutated profiles, the memory bound,
  the memory scan, outputs holding no secret, and a build capped at 64 MiB of linear memory).
- **Release checks**: no `test-support` feature (the deterministic generator) in the release build, its exports
  equal to `rust/release_exports.txt`, the size record, and, in CI or with `WA_CHECK_REPRODUCIBILITY=1`, two
  more release builds in two other directories giving the same bytes. The modules are built from a staged copy of
  the sources under `$WA_BUILD_ROOT/module/*/workspace/`, whose generated cargo workspace holds the library crates
  too, so that cargo hashes their paths relative to it rather than by the checkout directory.
- **TypeScript tests** (Vitest): the API, errors, lifecycle, termination, metadata, options, streams and files,
  and the golden cases, under Node.js 22 and 26 and in Chromium, Firefox and WebKit (browser mode with Playwright),
  the runtime-neutral part also under Deno and Bun; the page scenarios (content security policy, MIME type, a Vite
  build, the Worker); with `WA_RUN_LARGE_PAYLOAD_TESTS=1`, the 2^32 + 17 bytes test; with
  `WA_MEASURE_THROUGHPUT=1`, the throughput figures above.
- **Interop**: `interop/` holds the Node.js launchers of the `wasm32-wasip1` build of the Rust host tools, which the
  interoperability suite of `ports/reimplementations/c-language/tests/interop/` drives together with a native build.
