# Flightbox encryptor: specification for reimplementation

Status: reference specification of the existing Python behaviour, written 2026-11-11.

Scope: **only the ENCRYPTOR workflow**, i.e. turning a payload plus a *cryptoconf* into a
*cryptainer*. Cryptainer storage and listing, decryption, revelation requests, trustee
(keystore) management and key generation for trustees are **out of scope**, except where the
encryptor must produce data in the exact format they expect.

The goal is to allow reimplementations in other languages (C, Rust, Go, Kotlin, Swift, JS...), the
way `ports/reimplementations/micropython/` already reimplements the platform layer, and to produce cryptainers that the
existing `wacryptolib` decryptor accepts without changes.

Sources of truth (in this repository):

| Topic | File |
|---|---|
| Portable core algorithm ("flightbox") | `src/wacryptolib/cryptainer/_flightbox.py` (copied verbatim to `ports/reimplementations/micropython/src/cryptainer/_flightbox.py`) |
| CPython platform utilities and payload encryption | `src/wacryptolib/cryptainer/_encryptor.py` |
| Streaming payload encryption | `src/wacryptolib/cipher.py` (`PayloadEncryptionPipeline`, `*EncryptionNode`), `src/wacryptolib/cryptainer/_encryption_pipeline.py` |
| Signatures of digests | `src/wacryptolib/cryptainer/_signing.py`, `src/wacryptolib/signature.py` |
| Cipher primitives | `src/wacryptolib/cipher.py`, `src/wacryptolib/keygen.py`, `src/wacryptolib/_crypto_backend/pycryptodome.py` |
| Shamir shared secret | `src/wacryptolib/utilities/data_utils.py`, `src/wacryptolib/_crypto_backend/pycryptodome_secret_sharing.py` (vendored as `ports/reimplementations/micropython/src/cryptainer/pycryptodome_secret_sharing.py`) |
| Extended JSON | `extjson` package (vendored as `ports/reimplementations/micropython/lib/extjson.py`) |
| WA-CBOR (binary document format of cryptainer files and key ciphertexts) | `docs/specifications/wa_cbor_document_format.md` (normative), `src/wacryptolib/utilities/wacbor.py` |
| Cryptoconf / cryptainer schemas | `src/wacryptolib/cryptainer/_validation.py` |
| MicroPython platform utilities | `ports/reimplementations/micropython/src/cryptainer/flightbox_utilities_implementation.py`, `ports/reimplementations/micropython/src/cryptainer/fallback_adapter.py`, `ports/reimplementations/micropython/src/cryptainer/payload_encryption.py` (step 2) |
| Pure-Python HPKE X25519 seal | `src/wacryptolib/_crypto_backend/fallback/hpke_x25519_seal.py` (vendored in `ports/reimplementations/micropython/lib/`) |
| Device profile (input of embedded encryptors) | `docs/flightbox_specifications/flightbox_device_profile_specification.md` |
| Host command-line tools of the ports (`wa_flightbox_encrypt_file_cli`, `wa_flightbox_test_driver`) | `docs/flightbox_specifications/flightbox_cli_specification.md` |
| C reimplementation (steps 1 to 3, informative) | `ports/reimplementations/c-language/` (`README.md`, unit test vector generators in `tests/unit/generate_*.py`, interop suites in `tests/interop/`) |
| Rust reimplementation (steps 1 to 3, informative) | `ports/reimplementations/rust/` (`README.md`, test vectors as JSON files in `test_vectors/`, checked by the interop suites of the C tree) |
| Go reimplementation (steps 1 to 3, informative) | `ports/reimplementations/go/` (`README.md`; tests reading the Rust tree's test vectors, interop suites of the C tree run against its host tools) |
| Compatibility corpus (cryptoconfs, cryptainers, cipherdicts, keystores) | `compatibility/` (`README.md`, section "Using the corpus from another implementation") |

The key words MUST, SHOULD and MAY are used in the RFC 2119 sense.

---

## 1. Overview

### 1.1 Terminology

| Term | Meaning |
|---|---|
| **cryptoconf** | Tree (JSON-like dict) describing *how* to encrypt: payload cipher layers, key cipher layers, trustees, shared secrets, signatures. Input of the encryptor. |
| **cryptainer** | Tree produced by the encryptor: a deep copy of the cryptoconf enriched with encrypted keys, integrity tags, signatures, identifiers, metadata and the payload ciphertext (inline or offloaded). |
| **trustee** | Entity holding asymmetric keypairs, identified by a small dict (see §5.3). The encryptor only needs its **public** keys (and, for signatures, its ability to sign a digest). |
| **keychain_uid** | UUID selecting one keypair set inside a trustee's keystore. A trustee holds at most one keypair per `(keychain_uid, key_algo)`. |
| **symkey** | Dict of random secrets for a symmetric cipher, e.g. `{"key": <32 bytes>, "iv": <16 bytes>}`. |
| **cipherdict** | Dict returned by a cipher, e.g. `{"ciphertext": ...}` or `{"ciphertext_chunks": [...]}`. |
| **key_ciphertext** | Bytes: the serialization, in Extended JSON or WA-CBOR as stated by the sibling `key_ciphertext_format` field (§2), of the *outermost* cipherdict of a chain of key cipher layers. |
| **secrets** | Sensitive, in-memory-only extract (symkeys + hash algo lists) used to encrypt the payload. MUST never be persisted. |

### 1.2 Encryption workflow

```
                    cryptoconf, cryptainer_metadata
                                 │
   ┌─────────────────────────────▼─────────────────────────────┐
   │ STEP 1 — Flightbox core (§6)                               │
   │   generate_cryptainer_base_and_secrets()                   │
   │   - deep-copy cryptoconf into a new cryptainer             │
   │   - for each payload cipher layer: random symkey,          │
   │     encrypted through its key cipher layers (recursive:    │
   │     asymmetric / symmetric sub-key / Shamir shared secret) │
   │   - fill identifiers, state STARTED                        │
   └───────────────┬───────────────────────────┬───────────────┘
                   │ cryptainer (no payload)    │ secrets (symkeys!)
                   │                            ▼
                   │        ┌──────────────────────────────────────┐
                   │        │ STEP 2 — Payload encryption (§7)      │
   payload ───────────────► │  one-shot, or streamed chunk by chunk │
                   │        │  through all payload cipher layers;   │
                   │        │  digests of plaintext & ciphertexts,  │
                   │        │  MAC tags                             │
                   │        └──────────────┬───────────────────────┘
                   │                       │ ciphertext, integrity tags
   ┌───────────────▼───────────────────────▼───────────────────┐
   │ STEP 3 — Authentication data (§8)                          │
   │   payload_macs, payload_digest_value, optional signatures  │
   │   by trustees, state FINISHED                              │
   └─────────────────────────────┬─────────────────────────────┘
                                 ▼
               cryptainer (JSON or CBOR) + ciphertext (inline or offloaded, §9)
```

Step 1 is the portable "flightbox" algorithm proper (`FlightBox` class). It is purposely
written with **dependency injection** only: every platform-specific operation goes through a
`FlightboxUtilities` object (§10). Steps 2 and 3 are currently implemented by
`CryptainerEncryptor` in CPython; the MicroPython port implements step 1 and the payload encryption of
step 2, without digests (§10.1).

### 1.3 Security properties (threat model)

What a finished cryptainer at rest gives, against someone who can read and rewrite its files:

- **Confidentiality**: the payload and its keys can only be decrypted with the private keys of the
  trustees (or a threshold of them, for shared secrets).
- **No authenticity without signatures**: trustee public keys are not secret, so anyone holding them can
  build a complete new cryptainer, with any payload, metadata and `cryptainer_uid`, that readers decrypt
  without any error. Only payload signatures (§4), verified against signers that the verifier knows out of
  band (the signer description itself is in the cryptainer), tell a genuine cryptainer from a forged one.
  Implementations without signatures (MicroPython, C and Rust profiles, §10) produce cryptainers that are
  confidential but not authentic.
- **Payload integrity comes from AEAD layers only**: the tag of an `AES_EAX` or `CHACHA20_POLY1305` payload
  layer (§3.4) covers the ciphertext it produced, and since each layer encrypts the output of the previous
  one, a single AEAD layer at any position of the chain makes any change of the payload ciphertext fail
  decryption. `AES_CBC` has no tag: a chain made of `AES_CBC` layers only is malleable, e.g. flipping bits
  of ciphertext block *i* flips the same bits of plaintext block *i + 1* (block *i* comes out garbled), and
  leading blocks can be dropped, while readers decrypt the result without any error. Cryptoconfs SHOULD
  have at least one AEAD payload layer, and `AES_CBC` SHOULD NOT be the only payload cipher of a chain
  unless the cryptainer is signed and its signatures are verified as above. (As symmetric key cipher,
  `AES_CBC` is less exposed: tampering with key ciphertexts gives unparseable structures or wrong keys,
  which an AEAD payload layer then detects.)
- **What readers report**: wacryptolib reports, as `SIGNATURE_ERROR` entries of its operation report, every
  failed signature check (`ERROR` criticity), and a payload which went through no AEAD layer (or whose tags
  were not verified) and has no verified signature (`WARNING` criticity), such as that of an `AES_CBC`-only
  unsigned cryptainer; the payload is still returned in both cases. Since the signature descriptions come
  from the cryptainer, a stripped or replaced signature only shows up against signers known out of band:
  its decryptor takes them as an optional `expected_signers` list of trustees, an expected signer without a
  verified signature being an `ERROR`, and a signature by another trustee a `WARNING`. Its CLI encrypts with
  `CHACHA20_POLY1305` by default, and warns when a cryptoconf it validates or summarizes has no AEAD
  payload layer; existing `AES_CBC`-only cryptainers stay readable.
- **Cleartext fields are not authenticated**: `cryptainer_metadata`, `cryptainer_uid`, `keychain_uid` and
  the cipher layer descriptions can be rewritten, and key ciphertexts can be moved to another cryptainer.
  Each asymmetric key struct holds the metadata given at encryption time (§6.5): with `ECIES_X25519` and
  `ML_KEM_768` it is sealed by an AEAD with the key bytes; with `RSA_OAEP` each 60-byte chunk is protected
  on its own, so that someone holding the public key can splice chunks of their own. Readers SHOULD compare
  the root `cryptainer_metadata` with the metadata of every key struct they decrypt, as canonical Extended
  JSON (§2.1) so that both document formats compare equal, and report any difference as an integrity error;
  wacryptolib then adds a `METADATA_INTEGRITY_ERROR` entry to the operation report, the payload being still
  returned. Matching root metadata is only as trustworthy as these key structs.
- **Plaintext signatures disclose a digest of the plaintext**: each conf of `payload_plaintext_signatures`
  stores its `payload_digest_value` (§8), an unsalted SHA-2 or SHA-3 digest of the whole plaintext, in clear,
  even under `SKIP_SIGNING`. Anyone reading the cryptainer can thus confirm a guessed plaintext by hashing
  it, and the signature, verifiable with the signer's public key, confirms the same digest. This matters for
  payloads that can be guessed: short, low-entropy, or taken from a known set (e.g. a known file, a yes/no
  answer). The confs of `payload_ciphertext_signatures` only disclose digests of ciphertexts, and should be
  preferred for such payloads.
- **Trustee locations come from the cryptainer**: trustee descriptions (`key_cipher_trustee`,
  `payload_signature_trustee`, and so the `jsonrpc_url` of `jsonrpc_api` trustees) are cleartext fields
  too. A reader that contacts the remote trustees named in a cryptainer, as wacryptolib's decryptor does,
  can be made by a rewritten `jsonrpc_url` to contact any host, revealing to it that, and when, the
  cryptainer is opened, and sending it the key ciphertexts and the root metadata of the revelation
  requests; the key struct such a host answers is then used like a genuine one. Readers SHOULD only contact
  trustees they know out of band, e.g. by checking the URL of each `jsonrpc_api` trustee against a list of
  their own before decrypting.

---

## 2. Extended JSON serialization (`dump_to_json_bytes`)

Every intermediate structure that gets encrypted (symkeys, key structs, cipherdicts, shards),
as well as the final cryptainer file, is serialized by default with the **Extended JSON** dialect
of the `extjson` package (MongoDB Extended JSON, *relaxed* mode), then UTF-8 encoded. Both may
instead use WA-CBOR, independently of each other (see the end of this section).

Encoding rules (encoder side, `canonical=False`):

| Native value | JSON encoding |
|---|---|
| dict (string keys) | JSON object |
| list **and tuple** | JSON array (tuples become arrays) |
| str | JSON string |
| int | plain JSON number (NOT `$numberInt`) |
| bool, null | `true` / `false` / `null` |
| float | plain JSON number; NaN / ±Infinity as `{"$numberDouble": "NaN"}` / `"Infinity"` / `"-Infinity"` |
| bytes | `{"$binary": {"base64": "<standard base64, padded, no newline>", "subType": "00"}}` |
| UUID | `{"$uuid": "<32 lowercase hex chars, no dashes>"}` |
| timezone-aware datetime | `{"$date": "YYYY-MM-DDTHH:MM:SS[.mmm]<offset or Z>"}` (UTC offset `+00:00` written as `Z`; naive datetimes are rejected) |
| Decimal | `{"$numberDecimal": "<str>"}` |

Formatting:

- CPython: `json.dumps(..., sort_keys=True)` with default separators (`", "` and `": "`),
  `ensure_ascii=True`.
- MicroPython: same but **keys are not sorted** (and non-ASCII characters may be emitted raw);
  this is an accepted deviation of the port, see §10.1.

Text strings, dict keys included, MUST be sequences of Unicode scalar values, as in WA-CBOR: no lone
surrogate (a code point of U+D800..U+DFFF, raw or as a `\uXXXX` escape that is not half of a pair), and the
output MUST be well-formed UTF-8 (no encoded surrogate, no overlong form, nothing above U+10FFFF). JSON
libraries don't ensure it: MicroPython's `json` writes the bytes of its `str` as they are, and these may be
ill-formed, while CPython's `json` escapes lone surrogates as `\udXXX`. Encryptors MUST therefore check their
input text (§5.4).

**Byte-exactness is NOT required for interoperability**: every serialized structure is either
encrypted (then decrypted and parsed back) or stored as-is, and the decoder only needs valid
JSON with the wrappers above. Reimplementations SHOULD nevertheless sort keys and use the
CPython separators, to ease cross-implementation comparisons and test fixtures.

Decoders also accept canonical forms (`$numberInt`, `$numberLong`, `$binary` with subType `"04"`
for UUIDs...), but an encoder MUST stick to the relaxed forms above for maximum compatibility.

Decoders of cryptainers and cryptoconfs MUST refuse a document holding an object with the same key
twice, at any depth (`$`-wrappers included), and the bare constants `NaN`, `Infinity` and
`-Infinity`, which are not JSON: a duplicate key would otherwise be resolved differently by
different parsers, and WA-CBOR, which refuses duplicate map keys, could not hold the same tree.
Encoders MUST NOT write them: NaN and infinite floats are written as `{"$numberDouble": "NaN"}`,
`{"$numberDouble": "Infinity"}` and `{"$numberDouble": "-Infinity"}`. This applies to the
structures serialized in Extended JSON key ciphertexts too. wacryptolib reads cryptainers,
cryptoconfs and these structures this way (`ExtendedJsonDecodingError`), but does not yet check
the base64 text of `$binary` wrappers nor the range and text of integer and number wrappers
strictly.

Below, `J(x)` denotes `dump_to_json_bytes(x)`.

**WA-CBOR** is the deterministic CBOR dialect specified in
`docs/specifications/wa_cbor_document_format.md`, which carries exactly the same document trees
as relaxed Extended JSON. `C(x)` denotes its serialization `dump_to_cbor_bytes(x)`, whose output
is byte-exact (unlike `J()`).

Two formats are chosen independently:

- the **cryptainer file format**: the final cryptainer file is written with `J()` or `C()` (§9.1);
- the **key ciphertext format** `F`, `"json"` (default) or `"cbor"`: the intermediate structures
  that get encrypted (symkeys, shards, key structs, and the cipherdicts serialized between key
  cipher layers) are serialized with `S_F`, where `S_json = J` and `S_cbor = C`.

`F` is stated by a `key_ciphertext_format` field next to each `key_ciphertext` of the cryptainer,
written only when `F` is `"cbor"` (an absent field means `"json"`, so JSON-mode cryptainers keep the
exact form of earlier releases). `F` governs the whole chain that produces that `key_ciphertext`,
shard chains included, but not the chain of a nested symmetric key layer, whose own
`key_ciphertext` has its own field (§6.4). Readers MUST take `F` from that field, never guess it
from the bytes. An encryptor SHOULD use one `F` for a whole cryptainer, `"cbor"` giving smaller key
ciphertexts (e.g. fewer RSA-OAEP chunks); constrained devices MAY implement only one of
the two serializations.

### 2.1 Byte-exact Extended JSON (recommended)

Byte-exactness of `J` is not needed for decryption, but a writer reproducing CPython's
`dump_to_json_bytes()` byte for byte can be tested against wacryptolib by plain comparison (re-encoding a
loaded cryptainer, fixtures, deterministic-RNG runs). The C writer does so; reimplementations SHOULD do the
same, by these rules, which only concern the types an encryptor writes (no floats, datetimes nor decimals):

- **Whitespace**: exactly `", "` between items and `": "` after keys, nothing else: no indentation, no
  trailing newline. `{}` and `[]` for empty containers.
- **Key order**: object keys sorted by Unicode **code point**, at every level, wrappers included
  (`"base64"` before `"subType"`). Code point order equals the byte order of the UTF-8 encodings, but
  differs from the UTF-16 code unit order used by some languages' default string comparison (JavaScript,
  Java, C#): CPython sorts the key `"\ue000"` before `"\ud83d\ude00"` (U+E000 before U+1F600), UTF-16 the reverse.
- **Strings**: `"` and `\` are written `\"` and `\\`; U+0008, U+000C, U+000A, U+000D and U+0009 are written
  `\b`, `\f`, `\n`, `\r` and `\t`; every other code point below U+0020 or from U+007F up is written `\uXXXX`
  with **four lowercase** hex digits, code points above U+FFFF as a UTF-16 surrogate pair (U+1F600 is `\ud83d\ude00`).
  `/` is **not** escaped. The output is therefore pure ASCII.
- **Integers**: plain decimal, `-` sign only when negative, no exponent; CPython writes any size, but
  values outside the signed 64-bit range are not portable (§5.4).
- **Bytes**: standard base64 alphabet (`+`, `/`) with `=` padding, empty bytes giving `""`:
  `{"$binary": {"base64": "AP8=", "subType": "00"}}`.
- **UUIDs**: `{"$uuid": "<32 lowercase hex digits>"}`.

Example (as Python would write it): `J({"z": "\x7f\xe9\U0001f600/\x01\t", "t": True, "m": None, "b": UUID(int=1),
"a": [1, b"\x00\xff"]})` is

```
{"a": [1, {"$binary": {"base64": "AP8=", "subType": "00"}}], "b": {"$uuid": "00000000000000000000000000000001"}, "m": null, "t": true, "z": "\u007f\u00e9\ud83d\ude00/\u0001\t"}
```

Pitfalls of general-purpose JSON libraries: compact separators by default (`","`, `":"`), raw UTF-8 output
instead of `\u` escapes, uppercase hex digits, escaped `/`, keys kept in insertion order or sorted by UTF-16
code units, and bytes or UUIDs serialized as bare strings or arrays. A writer built on such a library
still produces decryptable cryptainers if it emits the wrappers above, but not byte-identical ones.

### 2.2 WA-CBOR key ciphertexts

`C` is the core deterministic encoding of RFC 8949 section 4.2.1, as normatively specified in the WA-CBOR
specification: shortest heads, definite lengths, and map keys sorted by the **bytewise order of their
encodings**, which puts shorter text keys first. The key order of the same structure therefore usually
differs between `J` and `C`:

| Structure | `J` key order | `C` encoding (example values) |
|---|---|---|
| `AES_CBC` symkey | `iv`, `key` | `a2 62 6976 50 <16 bytes> 63 6b6579 58 20 <32 bytes>` |
| `AES_EAX` / `CHACHA20_POLY1305` symkey | `key`, `nonce` | `a2 63 6b6579 58 20 <32 bytes> 65 6e6f6e6365 50 <16 bytes>` (`4c <12 bytes>` for ChaCha) |
| key struct | `cryptainer_metadata`, `key_bytes` | `a2 69 "key_bytes" 42 0102 73 "cryptainer_metadata" f6` (null metadata) |
| AEAD cipherdict | `ciphertext`, `tag` | `a2 63 "tag" 41 02 6a "ciphertext" 41 01` |
| HPKE cipherdict | `ciphertext`, `kem_ciphertext` | `ciphertext` first too |
| shard `(1, b"\xaa")` | `[1, {"$binary": {"base64": "qg==", "subType": "00"}}]` | `82 01 41 aa` (an array, never a map) |

Every intermediate structure is a map with text keys, except shards (2-item arrays); bytes are byte strings
(major type 2), UUIDs (only inside metadata) tag 37, and `null` metadata is `f6`. Since `C` is byte-exact, a
WA-CBOR key ciphertext chain is fully reproducible under a deterministic RNG.

Serialized sizes, useful to size buffers, with null metadata and RSA-2048 (each RSA-OAEP chunk wraps up to
60 bytes, §3.5):

| Payload algo | `S_F(symkey)`, J / C | `S_F(key struct)` of it, J / C | RSA-OAEP chunks, J / C |
|---|---|---|---|
| `AES_CBC` | 173 / 59 bytes | 320 / 93 bytes | 6 / 2 |
| `AES_EAX` | 176 / 62 bytes | 324 / 96 bytes | 6 / 2 |
| `CHACHA20_POLY1305` | 168 / 58 bytes | 312 / 92 bytes | 6 / 2 |

Each enclosing layer grows the bytes again: `J` expands every wrapped byte string by about 4/3 plus a
44-byte wrapper, `C` by a 1 to 9-byte head. An `RSA_OAEP` layer wrapping the output of another one multiplies its size,
each 60-byte chunk becoming a `k`-byte one: by about 4.3 (RSA-2048) to 8.5 (RSA-4096) in `C`, and 5.7 to 11.4 in `J`;
section 6.2 ("Chain length") therefore recommends at most two such layers in a row.

---

## 3. Primitives

### 3.1 Randomness

All secrets (symmetric keys, IVs, nonces, Shamir coefficients, ephemeral HPKE keys, RSA-OAEP
seeds, UUID random parts) MUST come from a cryptographically secure RNG (`os.urandom()`
equivalent, hardware RNG on microcontrollers). A seedable/pseudo-random generator MUST NOT be
used.

On microcontrollers, the generator behind `os.urandom()` or its equivalent depends on the board,
and is only secure under conditions which the integrator MUST check in the documentation of the
chip and of its firmware, before deploying an encryptor:

- the generator MUST be seeded by a physical entropy source when the first secret is drawn. For
  example, the hardware RNG of ESP32 chips only gives true random numbers while the RF subsystem
  (Wi-Fi or Bluetooth) is running, or while the bootloader entropy source is enabled; otherwise
  its output is pseudo-random, and such a board MUST enable one of them before encrypting;
- raw entropy sources which are biased or correlated (e.g. the ring oscillator bit of the RP2040)
  MUST be conditioned before use, by the firmware or by the encryptor; a dedicated TRNG (e.g. that
  of the RP2350, or of STM32 chips) SHOULD be preferred when the board has one;
- implementations SHOULD route every draw through a single function, which can then condition the
  output (e.g. hash a larger sample, or run a hash-DRBG seeded from it) and run health tests: a
  startup test, and a repetition test refusing a sample equal to the previous one or all zeros.
  A failed test MUST stop the encryption before any output is produced.

A random draw of 16 bytes or more that comes back all zero SHOULD be refused with the randomness
failure; draws shorter than 16 bytes are not checked.

The MicroPython port does so (§10.1); the C, Rust and Go encryptors take their generator from
the integrator, through their random hook, and refuse all-zero draws of 16 bytes or more.

### 3.2 UUID0 (`generate_uuid0`)

Used for `cryptainer_uid` and for the default `keychain_uid`. 16 bytes:

```
tsi      = floor(unix_time_seconds_as_float * 10000)      # 1/10000 s resolution
t_bytes  = last 6 bytes of big-endian uint64(tsi)          # drop 2 most significant bytes
r_bytes  = 10 random bytes
uuid     = UUID(bytes = t_bytes || r_bytes)
```

No RFC 4122 version/variant bits are set. The time prefix only makes UUIDs roughly sortable;
uniqueness comes from the 80 random bits. Any reimplementation MUST keep at least these 80
random bits; the time prefix SHOULD be kept for consistency.

Details: `tsi` is truncated toward zero, then reduced modulo 2^48 by dropping the two high bytes
(irrelevant before year 2861). CPython reads the clock before drawing the random bytes. A device
without a wall clock (or whose clock read fails) MAY write a zero time prefix: nothing reads it back,
and decryption never depends on it. A clock that is wrong but monotonic is harmless too.

### 3.3 Symmetric key generation (`generate_symkey(cipher_algo)`)

| `cipher_algo` | Generated symkey dict |
|---|---|
| `AES_CBC` | `{"key": random(32), "iv": random(16)}` |
| `AES_EAX` | `{"key": random(32), "nonce": random(16)}` |
| `CHACHA20_POLY1305` | `{"key": random(32), "nonce": random(12)}` |

Keys MUST be 32 bytes (the decryptor rejects keys shorter than 32 bytes). Each symkey is used
for exactly one encryption, so the fixed IV/nonce stored next to the key is safe.

CPython draws the key first, then the IV or nonce (`keygen.py`). This order is not observable by the
decryptor, but implementations SHOULD keep it, so that runs under a deterministic RNG can be compared
with wacryptolib's (§6.8).

The symkey is serialized as `S_F(symkey)` (§2), e.g. with `F = json`
`{"iv": {"$binary": {...}}, "key": {"$binary": {...}}}`, and **these bytes** are what gets
encrypted by key cipher layers.

### 3.4 Symmetric ciphers

All of them are usable both as **payload cipher** (`payload_cipher_algo`, streamable) and as
**key cipher** (`key_cipher_algo` of a symmetric key layer, one-shot). No associated data (AAD /
EAX header) is ever used.

| Algo | Primitive | One-shot cipherdict | Payload MACs (`payload_macs`) |
|---|---|---|---|
| `AES_CBC` | AES-256-CBC, **PKCS#7 padding** to 16 bytes (a full padding block is added when the plaintext length is already a multiple of 16) | `{"ciphertext": bytes}` | `{}` (empty dict) |
| `AES_EAX` | AES-256 in EAX mode (Bellare-Rogaway-Wagner, as in pycryptodome `AES.MODE_EAX`), 16-byte nonce, 16-byte tag, no header | `{"ciphertext": bytes, "tag": bytes(16)}` | `{"tag": bytes(16)}` |
| `CHACHA20_POLY1305` | ChaCha20-Poly1305 AEAD of RFC 8439 (12-byte nonce), empty AAD, 16-byte tag | `{"ciphertext": bytes, "tag": bytes(16)}` | `{"tag": bytes(16)}` |

Streaming (§7.2) MUST produce exactly the same ciphertext and tag as the one-shot form.

`AES_CBC` gives confidentiality only: a payload chain without any `AES_EAX` or `CHACHA20_POLY1305` layer can
be altered without detection (§1.3).

`AES_EAX` details, for libraries without an EAX mode (it is easily built from AES-ECB and
CMAC): with `OMAC_t(M) = CMAC-AES-256(key, [t]_16 || M)`, where `[t]_16` is the 16-byte block holding
the integer `t` big-endian (15 zero bytes, then `t`):

```
N   = OMAC_0(nonce)
C   = AES-256-CTR(key, initial counter block = N, plaintext)   # 128-bit big-endian counter, + 1 per block, modulo 2^128
H   = OMAC_1(b"")                                              # empty header, still MACed
tag = N xor H xor OMAC_2(C)                                    # 16 bytes, never truncated
```

The whole 16-byte block is the counter (no nonce/counter split), so it wraps from `ff...ff` to `00...00`;
CTR implementations limited to a 32 or 64-bit counter give wrong output when the low bytes of `N` carry
over. `AES_CBC` uses the stored `iv` as is; `CHACHA20_POLY1305` is the RFC 8439 AEAD construction
(block counter 1 for the first plaintext block, block 0 giving the Poly1305 key).

Empty plaintexts are legal everywhere: `AES_CBC` then gives one 16-byte padding block, `AES_EAX` and
`CHACHA20_POLY1305` an empty ciphertext and a 16-byte tag.

### 3.5 Asymmetric ciphers (key wrapping)

They are only used in key cipher layers, to encrypt a **key struct** (§6.5) with a trustee's
public key.

#### RSA_OAEP

- RSA key size MUST be ≥ 2048 bits (the encryptor raises otherwise).
- RSAES-OAEP (PKCS#1 v2.2) with **SHA-512** as hash, **MGF1-SHA-512**, empty label.
- The plaintext is cut into consecutive chunks of **60 bytes** (`RSA_OAEP_CHUNKS_SIZE`), the
  last one possibly shorter, with **no padding** at chunk level; each chunk is encrypted
  separately (fresh OAEP seed each time). An empty plaintext yields zero chunks.
- Cipherdict: `{"ciphertext_chunks": [bytes, bytes, ...]}` (each item is `k` bytes long,
  `k` = modulus size in bytes). The legacy name `digest_list` MUST NOT be produced.
- Per chunk `M` (RFC 8017 section 7.1.1, `hLen` = 64): `lHash = SHA-512(b"")`;
  `DB = lHash || PS || 0x01 || M` with `PS` zero bytes, `len(DB) = k − 65`; `seed` = **64 fresh random
  bytes**; `maskedDB = DB xor MGF1-SHA-512(seed, k − 65)`; `maskedSeed = seed xor MGF1-SHA-512(maskedDB, 64)`;
  `EM = 0x00 || maskedSeed || maskedDB`; the chunk ciphertext is `EM^e mod n` written big-endian on
  exactly `k` bytes, **leading zero bytes kept**. Seeds are drawn in chunk order.

#### ECIES_X25519

HPKE (RFC 9180), **Base mode**, single-shot seal:

- KEM `0x0020` DHKEM(X25519, HKDF-SHA256), KDF `0x0001` HKDF-SHA256, AEAD `0x0003`
  ChaCha20-Poly1305.
- `info = b""`, `aad = b""`, a single `Seal()` per context (sequence number 0).
- Recipient public key: raw 32-byte X25519 public key (CPython loads it from a PEM
  `SubjectPublicKeyInfo`; MicroPython receives the raw bytes).
- Cipherdict: `{"kem_ciphertext": enc (32 bytes, ephemeral public key), "ciphertext": sealed bytes (plaintext length + 16-byte tag)}`.
- RFC 9180 Appendix A.2 test vectors apply.

The whole computation, for libraries offering X25519, HKDF-SHA256 and ChaCha20-Poly1305 but no HPKE
(RFC 9180 sections 4, 4.1, 5.1 and 5.2; `||` is concatenation, `I2OSP(x, n)` the n-byte big-endian
encoding):

```
LabeledExtract(suite, salt, label, ikm)    = HKDF-Extract(salt, b"HPKE-v1" || suite || label || ikm)
LabeledExpand(suite, prk, label, info, L)  = HKDF-Expand(prk, I2OSP(L, 2) || b"HPKE-v1" || suite || label || info, L)

# Encap, DHKEM(X25519, HKDF-SHA256)
kem_suite     = b"KEM" || I2OSP(0x0020, 2)
skE           = 32 fresh random bytes            # clamped by X25519 itself
enc           = X25519(skE, 9)                   # = kem_ciphertext
dh            = X25519(skE, pkR)                 # all-zero dh: MUST fail
kem_context   = enc || pkR
eae_prk       = LabeledExtract(kem_suite, b"", b"eae_prk", dh)
shared_secret = LabeledExpand(kem_suite, eae_prk, b"shared_secret", kem_context, 32)

# Key schedule, mode_base (0x00), info = b""
suite         = b"HPKE" || I2OSP(kem_id, 2) || I2OSP(0x0001, 2) || I2OSP(0x0003, 2)
context       = 0x00 || LabeledExtract(suite, b"", b"psk_id_hash", b"")
                     || LabeledExtract(suite, b"", b"info_hash", b"")
secret        = LabeledExtract(suite, shared_secret, b"secret", b"")     # salt = shared_secret, empty psk
key           = LabeledExpand(suite, secret, b"key", context, 32)
base_nonce    = LabeledExpand(suite, secret, b"base_nonce", context, 12)

# Single Seal, sequence number 0
ciphertext    = ChaCha20-Poly1305(key, nonce = base_nonce, aad = b"", plaintext)   # includes the 16-byte tag
```

The ephemeral key MAY instead come from RFC 9180's `DeriveKeyPair` over 32 fresh random bytes; both are
indistinguishable to the decryptor. The exporter secret is never needed.

#### ML_KEM_768 (post-quantum)

HPKE (RFC 9180) Base mode, as implemented by pycryptodome ≥ 4.2 `Crypto.Protocol.HPKE`:
KEM ML-KEM-768 (FIPS 203), KDF HKDF-SHA256, AEAD ChaCha20-Poly1305 (`0x0003`), empty info and
AAD. Cipherdict: `{"kem_ciphertext": bytes, "ciphertext": bytes}` (same shape as
ECIES_X25519). Reimplementations MUST cross-check against pycryptodome (e.g. by decrypting
with wacryptolib, see §12, or with the `compatibility/cipherdicts/2026_post_quantum/ML_KEM_768/`
vectors), since the HPKE KEM
identifier of ML-KEM comes from an IETF draft.

Exact choices of pycryptodome 4.2, which a reimplementation MUST follow even if later revisions of the
draft (`draft-ietf-hpke-pq`) change them:

- KEM identifier **`0x0041`**, so `suite = b"HPKE" || 0x0041 || 0x0001 || 0x0003`; KDF HKDF-SHA256
  (`0x0001`), AEAD ChaCha20-Poly1305 (`0x0003`).
- Encap is FIPS 203 `ML-KEM.Encaps(ek)`, which consumes 32 fresh random bytes (`m`); `enc` is the ML-KEM
  ciphertext (1088 bytes) and `shared_secret` is the 32-byte ML-KEM shared key **as is**, with no
  `LabeledExtract`/`LabeledExpand` step around it (unlike DHKEM).
- The key schedule and the single `Seal` are then exactly those of ECIES_X25519 above.
- The encapsulation key SHOULD pass the FIPS 203 section 7.2 modulus check (every decoded 12-bit
  coefficient below 3329) before use.

### 3.6 Hash algorithms

Allowed values for `payload_digest_algo`: `SHA256`, `SHA512`, `SHA3_256`, `SHA3_512`
(standard FIPS 180-4 / FIPS 202 digests). A platform MAY support only a subset (e.g.
MicroPython's `hashlib` lacks SHA3); it MUST then refuse cryptoconfs requiring others.

### 3.7 Shamir secret sharing (`split_secret_into_shards`)

Input: `secret` (bytes, any length), `shard_count` n with `1 ≤ n ≤ 30`, `threshold_count` k with
`1 ≤ k ≤ n`. Output: a list of n tuples `(index, shard_bytes)`, index from 1 to n.

**Shard count limit.** A shared secret has at most **30 shards** (`MAX_SHARED_SECRET_SHARD_COUNT`).
Encryptors MUST reject, at validation time (§5.2), a cryptoconf or device profile with more shards in any
shared secret layer. Readers MUST reject a shard whose index is not an integer (booleans excluded) in
`1..30`, and duplicate indices within one shared secret, before any Shamir recombination; such a shard can
only come from tampering, since no conforming writer emits it.

```
padded  = PKCS7_pad(secret, block_size=16)        # always adds 1..16 bytes
chunks  = split padded into 16-byte chunks
for each chunk c:
    chunk_shares[c] = shamir_split_128(k, n, c)   # list of (i, 16 bytes), i = 1..n
for i in 1..n:
    shard_bytes_i = concatenation, in chunk order, of the 16-byte share i of every chunk
    shards.append((i, shard_bytes_i))
```

`shamir_split_128(k, n, secret16)` is pycryptodome's `Crypto.Protocol.SecretSharing.Shamir.split`
(with `ssss=False`), over **GF(2^128)**:

- Field element encoding: 16 bytes read as a **big-endian** 128-bit integer; bit *j* of that
  integer is the coefficient of x^j (the LSB is the constant term). This is NOT the
  bit-reflected GCM convention.
- Reduction polynomial: x^128 + x^7 + x^2 + x + 1. Addition is XOR, multiplication is
  carry-less multiplication modulo that polynomial.
- Polynomial: p(x) = c0 + c1·x + ... + c(k-1)·x^(k-1), with **c0 = secret16** and
  c1..c(k-1) fresh random 16-byte elements (independently drawn **for each chunk**).
- Share i = p(i), where the index i is encoded as the field element with integer value i;
  output as 16 big-endian bytes.
- Draw order (pycryptodome `Shamir.split`): for each chunk, in chunk order, the k − 1 random
  coefficients are drawn **highest degree first** (c(k-1), then c(k-2), ..., c1), then p is
  evaluated by Horner's rule. All chunks are split before any shard gets encrypted. Only the order
  of draws is fixed by this rule; it matters for deterministic-RNG comparisons, not for decryption.
- With k = 1, no random value is drawn.

Each shard tuple is then serialized as `S_F((i, shard_bytes))`, i.e. an **array**, e.g. with
`F = json` `[i, {"$binary": {...}}]`, which is what the decryptor expects (a 2-item list: int,
bytes).

Note: with k = 1, every shard equals the padded secret; this is intended (any single trustee
can then reveal the key).

---

## 4. Signatures (performed by trustees)

Signatures are produced by a trustee holding a private key, on a **digest** computed by the
encryptor; the encryptor only forwards the digest and stores the returned struct.

- Supported `payload_signature_algo`: `RSA_PSS`, `DSA_DSS`, `ECC_DSS`, `ML_DSA_65`.
- Signed message: `SHA512(digest || ascii(decimal(timestamp_utc)))`, `timestamp_utc` being an
  integer Unix timestamp chosen by the signer.
  - `RSA_PSS`: RSASSA-PSS, SHA-512, MGF1-SHA-512, salt length 64 (pycryptodome `pss` defaults).
  - `DSA_DSS` / `ECC_DSS`: FIPS 186-3 DSS, signature as raw fixed-length `r || s`
    (pycryptodome `DSS` "binary" encoding).
  - `ML_DSA_65`: FIPS 204 pure mode, over the 64 SHA-512 output bytes, context
    `b"wacryptolib-payload-signature-v1"`.
- Returned struct: `{"signature_value": bytes, "signature_timestamp_utc": int}`.
- A trustee refuses messages bigger than a digest: only the digest MUST be sent.

For a `local_keyfactory` trustee, the device itself is the signer (with a keypair created on
demand in its own keystore). For `authenticator` trustees (read-only imported public keys),
signing is impossible and fails. For `jsonrpc_api` trustees it is a remote call
(`get_message_signature(keychain_uid, message, signature_algo)`).

---

## 5. Input: the cryptoconf

### 5.1 Grammar

```
cryptoconf := {
    "payload_cipher_layers": [ payload_cipher_layer, ... ]     # NON-EMPTY, applied in order
    ?"payload_plaintext_signatures": [ signature_conf, ... ]   # signatures of the PLAINTEXT
    ?"keychain_uid": UUID                                      # default keychain for the whole tree
}

payload_cipher_layer := {
    "payload_cipher_algo": "AES_CBC" | "AES_EAX" | "CHACHA20_POLY1305",
    "key_cipher_layers": [ key_cipher_layer, ... ],            # NON-EMPTY, applied in order
    "payload_ciphertext_signatures": [ signature_conf, ... ]   # may be empty; signatures of THIS layer's ciphertext
       # legacy alias accepted in input: "payload_signatures"
}

key_cipher_layer := asymmetric_layer | symmetric_layer | shared_secret_layer

asymmetric_layer := {
    "key_cipher_algo": "RSA_OAEP" | "ECIES_X25519" | "ML_KEM_768",
    "key_cipher_trustee": trustee,
    ?"keychain_uid": UUID                                      # overrides the default keychain_uid
}

symmetric_layer := {                                           # wrap with a fresh symmetric SUB-key
    "key_cipher_algo": "AES_CBC" | "AES_EAX" | "CHACHA20_POLY1305",
    "key_cipher_layers": [ key_cipher_layer, ... ]             # NON-EMPTY; protects the sub-key
}

shared_secret_layer := {
    "key_cipher_algo": "[SHARED_SECRET]",
    "key_shared_secret_threshold": int,                        # 1 <= threshold <= number of shards
    "key_shared_secret_shards": [ { "key_cipher_layers": [ key_cipher_layer, ... ] }, ... ]  # 1 to 30 shards, each NON-EMPTY
}

signature_conf := {
    "payload_digest_algo": "SHA256" | "SHA512" | "SHA3_256" | "SHA3_512",
    "payload_signature_algo": "RSA_PSS" | "DSA_DSS" | "ECC_DSS" | "ML_DSA_65",
    "payload_signature_trustee": trustee,
    ?"keychain_uid": UUID
}

trustee := {"trustee_type": "local_keyfactory"}
         | {"trustee_type": "authenticator", "keystore_uid": UUID, ?"keystore_owner": str}
         | {"trustee_type": "jsonrpc_api", "jsonrpc_url": str}
```

The structure is recursive: shards and symmetric layers contain their own key cipher layers,
which may again be shared secrets or symmetric layers; the grammar sets no depth limit, and encryptors
cap the nesting as described in §5.2 ("Nesting depth").

Algorithm names are case-sensitive uppercase strings in the cryptoconf.

Value types, as checked by wacryptolib's schema (they are not obvious from the grammar):

- Every `keychain_uid` and `keystore_uid` is a **UUID value** (`{"$uuid": ...}` in Extended JSON, tag 37 in
  WA-CBOR); a UUID written as a text string is rejected.
- `key_shared_secret_threshold` is an integer; a boolean is rejected (beware of languages or decoders
  where `true` is the integer 1).
- A payload layer MUST contain **exactly one** of `payload_ciphertext_signatures` and the legacy
  `payload_signatures`; neither, or both, is invalid. Its list MAY be empty.
- `payload_plaintext_signatures` MAY be absent or empty, with the same meaning.
- `keystore_owner` and `jsonrpc_url` are any text strings, empty included.
- `ML_DSA_65` and the other signature algos are not valid `key_cipher_algo` values, and
  `key_ciphertext_format` is not allowed anywhere in a cryptoconf.
- Presence, not value, selects a `keychain_uid`: the nil UUID `00000000-0000-0000-0000-000000000000` is
  a valid, present value (Python's `or` only skips absent keys here, since UUID values are always truthy).

### 5.2 Validation

The CPython encryptor validates the whole cryptoconf against `CRYPTOCONF_SCHEMA_PYTHON`
(`_validation.py`) **before** any key generation, and rejects unknown keys. Reimplementations
SHOULD do the same (a JSON Schema export is available as `CRYPTOCONF_SCHEMA_JSON`).

Independently of that upfront validation, the flightbox core itself MUST raise a validation
error when:

- `payload_cipher_layers` is empty;
- any `key_cipher_layers` list is empty;
- a shared secret threshold is not in `1..len(key_shared_secret_shards)`;
- a shared secret has more than 30 shards (§3.7).

`cryptainer_metadata` MUST be a dict (JSON-serializable with §2 types) or null (§5.4).

All validation, of the cryptoconf, the metadata and the requested formats, MUST complete before the first
random draw and before any output is written: a rejected input leaves no file, not even a temporary one.
Implementations that resolve public keys from a fixed set (e.g. a device profile) SHOULD also resolve and
check every key before encrypting anything.

The reference (CPython) does so for the keys it can obtain locally and without side effect: before the
first random draw, it refuses key and signature algos which its crypto backend lacks (`ML_KEM_768` and
`ML_DSA_65` on the fallback backend, with `AlgorithmNotSupported`), and resolves and checks the keys of
`authenticator` trustees (a missing one being an error) and the existing keys of the `local_keyfactory`
trustee. It still resolves and checks these keys lazily, when their layer is encrypted, so after some
random draws (no partial output being written, §7.3):

- the keys of `jsonrpc_api` trustees, whose fetching is a remote call;
- the keys which the `local_keyfactory` trustee generates on demand;
- the keys of layers falling back to the root `keychain_uid`, when the cryptoconf has none (it is drawn
  during step 1).

A failure on such a key aborts the encryption without output, like any validation error.

**Nesting depth.** An encryptor MAY cap the nesting of key cipher layers, to bound recursion or stack use,
and MUST then reject deeper cryptoconfs at validation time, with a dedicated error (§5.5), never fail
half-way. The depth unit is the **key cipher nesting level**: the `key_cipher_layers` list of a payload
layer is at level 1, and the list inside a symmetric key layer or a shard is one level deeper than the list
holding that layer; asymmetric layers, and layers chained in one list, add no level. A cap SHOULD be at
least 8 (the default of the C, Rust and Go implementations, which accept caps from 1 to 64): an encryptor
with a lower cap remains conformant, but refuses cryptoconfs which other encryptors accept, so that its cap
SHOULD be documented. The cryptoconfs of the compatibility corpus reach level 3. Such a cap only
restricts what an encryptor accepts to produce: decryptors and other readers of cryptainers MUST accept
any nesting depth, within the item nesting limit of their document format (§5.4).

wacryptolib caps the nesting at 8 levels by default, counted as above, with the
`max_key_cipher_nesting_depth` argument of its encryption functions, `CryptainerEncryptionPipeline` and
`CryptainerStorage` (a larger value raises the cap, `None` disables it), and refuses deeper cryptoconfs
with a `SchemaValidationError` before any random draw, also when they were already validated. It also
checks the bound of the cryptainer file format, which matters for a raised or disabled cap: WA-CBOR
documents, hence WA-CBOR and flightbox cryptainer files, nest maps and arrays at most 64 levels deep, which
allows 30 key cipher nesting levels (15 when each level but the last is a shared secret); its streaming
pipeline, `CryptainerStorage`, and `encrypt_payload_into_cryptainer()` given a `cryptainer_file_format`
refuse deeper cryptoconfs for such files before any random draw
(`check_cryptoconf_fits_cryptainer_file_format()`), while Extended JSON files have no such bound.

**Key ciphertext size.** Each asymmetric layer encrypts a copy of the metadata with the key (§6.5), each
chained `RSA_OAEP` layer multiplies the size of its input by about 8.5 (512-byte chunks per 60-byte chunk
with RSA-4096 keys), and each shard of a shared secret gets its own chain: the key ciphertexts of a small
cryptoconf can thus take gigabytes and hours of work. An encryptor accepting untrusted cryptoconfs SHOULD
bound the total size of the key ciphertexts of a cryptainer (the `key_ciphertext` fields of its payload
layers and symmetric key layers) before any random draw, from the cryptoconf, the metadata and the key
ciphertext format. wacryptolib bounds it at 4 MiB by default, with the `max_total_key_ciphertext_size`
argument (`None` disables it): it estimates the total before any random draw, for RSA keys of 4096 bits
(which makes the estimate exact for such keys, `estimate_total_key_ciphertext_size()`), and checks the
actual total again once the key ciphertexts are built and before any output, for larger RSA keys, both
with a `SchemaValidationError`. Readers MUST accept key ciphertexts of any size.

### 5.3 Trustee public key resolution

`get_public_key(trustee, key_algo, keychain_uid)` returns the public key of the keypair
`(keychain_uid, key_algo)` of that trustee:

| `trustee_type` | Resolution |
|---|---|
| `local_keyfactory` | The device's own keystore; the keypair is generated on demand if missing. |
| `authenticator` | A *read-only* imported keystore identified by `keystore_uid` (public keys only). Missing key = error. |
| `jsonrpc_api` | Remote call `fetch_public_key(keychain_uid, key_algo)` on `jsonrpc_url`, returning a PEM. |

How keys are stored/transported is platform-specific (PEM in CPython; raw RSA `(n, e)` integers
or raw X25519 bytes in the MicroPython demo; raw keys in a WA-CBOR device profile for embedded
encryptors, `docs/flightbox_specifications/flightbox_device_profile_specification.md`).

Keys are looked up by **trustee identity**, `keychain_uid` and `key_algo`. The trustee identity is
`trustee_type` plus `keystore_uid` for `authenticator` trustees, plus `jsonrpc_url` for `jsonrpc_api`
trustees, and `trustee_type` alone for `local_keyfactory`; `keystore_owner` is informative and ignored
(wacryptolib's `get_trustee_id()`). The `keychain_uid` used is the layer's own one if present, else the
cryptainer's root one (§6.3). Every public key MUST satisfy the constraints of §11.2 before use.

### 5.4 Cryptainer metadata

`cryptainer_metadata` is copied into the cryptainer and into every key struct (§6.5), so it is
serialized with the cryptainer file format and with `F`. wacryptolib accepts, whatever the formats
actually used, any dict of §2 types that both formats carry faithfully: text map keys, at most 63 nesting
levels (WA-CBOR's 64, minus the level of the holding map), no Extended JSON keyword map, and only Unicode
scalar values in text (`check_cryptainer_metadata_sanity()`, see below); for portability, encryptors SHOULD
restrict metadata further, to what every reader handles:

- maps with text keys, arrays, text strings, booleans, null, bytes and UUIDs;
- integers within the signed 64-bit range (larger ones become bignums in WA-CBOR);
- floats, datetimes and decimals are valid in wacryptolib but MAY be refused by constrained encryptors
  (the C one rejects them as unsupported types).

Encryptors MUST reject metadata containing a single-key map whose key is an Extended JSON keyword
(`$binary`, `$uuid`, `$date`, `$numberInt`, `$numberLong`, `$numberDouble`, `$numberDecimal`,
`$undefined`), at any depth: it would be read back as a typed value, or fail to load. wacryptolib
rejects them at validation time, in both document formats.

Text strings written to cryptainers MUST be sequences of Unicode scalar values, so without lone surrogates
(§2, as WA-CBOR already requires): the keys and values of the metadata at any depth, and every other text
that the encryptor copies into the cryptainer, that is all the text of the cryptoconf (algo names, trustee
fields like `keystore_owner` or `jsonrpc_url`, uids given as text, and any other field an encryptor lets
through). Encryptors MUST reject anything else as an invalid input (§5.5), before any random draw (§5.2),
rather than leave it to their serializer: readers refuse ill-formed UTF-8 (wacryptolib's loader raises
`UnicodeDecodeError`), and since the metadata is also sealed inside every asymmetric key struct (§6.5), no
repair of the cleartext root would make such a cryptainer decryptable. Such text comes from strings built
from outside data (a device or file name, a line read from a UART...) on platforms whose strings don't
enforce it, like MicroPython, whose `str` accepts `chr(0xD800)` and, from `bytes.decode()`, encoded
surrogates, overlong forms and code points above U+10FFFF. Checking the UTF-8 bytes of each string strictly
(table 3-7 of the Unicode standard) works on every platform. wacryptolib refuses lone surrogates, whatever
the document format, in the metadata (`check_cryptainer_metadata_sanity()`) and in every string of the
cryptoconf, map keys included (`check_cryptoconf_sanity()`), before any random draw; its Extended JSON writer
itself would write a lone surrogate as a `\udXXX` escape, which CPython reads back but which can't be converted
to WA-CBOR.

Metadata nesting counts against the WA-CBOR limit of 64 levels, with the metadata map at level 2 both in
the cryptainer and in key structs: metadata itself MAY nest 63 levels, and an encryptor writing WA-CBOR
MUST reject deeper metadata before any random draw. These checks SHOULD be applied in Extended JSON mode
too, so that a cryptainer can always be converted between file formats.

### 5.5 Error categories

wacryptolib raises Python exceptions (mostly `ValueError` and schema errors) without stable codes. New
implementations SHOULD nevertheless report at least the following distinct categories, which the C
implementation uses (status names in parentheses, informative) and which its interop suites check:

| Category | Raised for | C status |
|---|---|---|
| decoding error | input bytes that are not a well-formed document (WA-CBOR rules, Extended JSON keyword maps), excessive item nesting excepted | `DECODING_ERROR` |
| unsupported format | unknown or missing format marker (e.g. `device_profile_format`) | `UNSUPPORTED_FORMAT` |
| unsupported type | valid document items the implementation doesn't handle (floats, datetimes, bignums...) | `UNSUPPORTED_TYPE` |
| invalid input | any schema violation of §5.1 and §5.2: unknown or missing keys, wrong types, unknown algo names, empty lists, bad threshold, both signature keys, metadata that is not a map or null, duplicate key entries, text that is not a sequence of Unicode scalar values (§5.4) | `INVALID_PROFILE` |
| unsupported feature | valid input outside the implemented subset: signatures, a disabled document format, an algorithm not built in | `UNSUPPORTED_SIGNATURE`, `UNSUPPORTED_FEATURE`, `UNSUPPORTED_ALGORITHM` |
| missing public key | an asymmetric layer resolving to no key (§5.3) | `MISSING_PUBLIC_KEY` |
| key constraint violation | a public key outside §11.2 (or the stricter device profile rules), an all-zero X25519 shared secret | `KEY_CONSTRAINT_VIOLATION` |
| nesting too deep | key cipher layers or metadata beyond the limits above, and document items nested deeper than the decoder's item nesting limit (64 levels at most in WA-CBOR), although such bytes are not a well-formed document either | `NESTING_TOO_DEEP` |
| platform failure | out of memory, randomness source failure, crypto library failure, output write failure | `OUT_OF_MEMORY`, `RANDOMNESS_FAILURE`, `CRYPTO_BACKEND_FAILURE`, `SINK_WRITE_FAILURE` |
| usage error | invalid arguments, calls in the wrong state (e.g. a chunk after finalization) | `INVALID_ARGUMENT`, `WRONG_STATE` |

When an input has several defects, which one is reported first is **implementation-defined**; tests
SHOULD use inputs with a single defect. For reference, the C implementation checks, in order: the
cryptoconf's allowed keys, then signature lists (rejected as unsupported), then each payload layer and its
key cipher layers depth first, then the root `keychain_uid`; device profiles are checked as listed in
section 9 of the device profile specification.

---

## 6. Step 1 — Flightbox core: cryptainer base and secrets

### 6.1 Entry point

```
function generate_cryptainer_base_and_secrets(cryptoconf, cryptainer_metadata = null,
                                              F = "json")
        -> (cryptainer, secrets)
```

```
 0. if F not in ("json", "cbor"): error                            # before any key generation
 1. assert cryptainer_metadata is null or a dict
 2. cryptainer_uid        = generate_uuid0()                       # ALWAYS fresh
 3. default_keychain_uid  = cryptoconf["keychain_uid"] if present and truthy
                            else generate_uuid0()
 4. cryptainer = deep_copy_without_aliasing(cryptoconf)            # §6.6
 5. if cryptainer["payload_cipher_layers"] is empty: validation error
 6. payload_plaintext_hash_algos =
        [s["payload_digest_algo"] for s in cryptainer.get("payload_plaintext_signatures", [])]
 7. payload_cipher_layer_extracts = []
 8. for layer in cryptainer["payload_cipher_layers"]:              # in order
        algo = layer["payload_cipher_algo"]
        if "payload_signatures" in layer:                          # legacy naming
            legacy = layer.pop("payload_signatures")
            if "payload_ciphertext_signatures" not in layer:
                layer["payload_ciphertext_signatures"] = legacy
        layer["payload_macs"] = null                               # filled at step 3
        symkey      = generate_symkey(algo)
        key_bytes   = S_F(symkey)
        layer["key_ciphertext"] = encrypt_key_through_multiple_layers(
                                      default_keychain_uid, key_bytes,
                                      layer["key_cipher_layers"], cryptainer_metadata, F)
        if F != "json":
            layer["key_ciphertext_format"] = F                     # absent means "json"
        payload_cipher_layer_extracts.append({
            "cipher_algo": algo,
            "symkey":      symkey,
            "hash_algos":  [s["payload_digest_algo"] for s in layer["payload_ciphertext_signatures"]],
        })
 9. cryptainer.update({
        "cryptainer_state":          "STARTED",
        "cryptainer_format":         "cryptainer_1.0",
        "cryptainer_uid":            cryptainer_uid,
        "keychain_uid":              default_keychain_uid,
        "payload_ciphertext_struct": null,          # MUST be filled before persisting (§9)
        "cryptainer_metadata":       cryptainer_metadata,
    })
10. secrets = {
        "payload_plaintext_hash_algos":  payload_plaintext_hash_algos,
        "payload_cipher_layer_extracts": payload_cipher_layer_extracts,
    }
11. return (cryptainer, secrets)
```

The input cryptoconf is never mutated. The CPython caller additionally deep-copies
`cryptainer_metadata` beforehand, so that the cryptainer does not alias caller data.

### 6.2 Chain of key cipher layers

```
function encrypt_key_through_multiple_layers(default_keychain_uid, key_bytes,
                                             key_cipher_layers, cryptainer_metadata, F) -> bytes
    if key_cipher_layers is empty: validation error
    initial = key_bytes
    for key_cipher_layer in key_cipher_layers:                     # in order
        key_cipherdict = encrypt_key_through_single_layer(
                             default_keychain_uid, key_bytes, key_cipher_layer,
                             cryptainer_metadata, F)
        key_bytes = S_F(key_cipherdict)                            # stays bytes all along
    assert key_bytes != initial                                    # safety net
    return key_bytes                                               # = key_ciphertext
```

So the *k*-th layer encrypts the serialization of the (*k*-1)-th layer's cipherdict, and
the result is the serialization of the **last** layer's cipherdict, both in format `F`. The
decryptor walks the list in reverse order.

**Chain length.** A cryptoconf SHOULD NOT have more than two `RSA_OAEP` layers that successively
wrap the same key bytes, since each one multiplies the size of the key ciphertext by 4 to 12
(section 2.2). The count goes along a `key_cipher_layers` list in order, `+1` per `RSA_OAEP`
layer, and continues into each shard of a shared secret (section 6.4), whose chain wraps a piece
of the current bytes; a symmetric key layer leaves it unchanged, its one-shot cipherdict
continuing the enclosing chain, while its own sub-chain wraps a fresh symkey and starts again from
zero; other asymmetric algorithms are not counted, their growth being small. For example,
`[RSA_OAEP, RSA_OAEP, shared secret of shards [RSA_OAEP]]` gives each shard a chain of 3, whereas
`[RSA_OAEP, RSA_OAEP, AES_EAX of sub-chain [RSA_OAEP, RSA_OAEP]]` stays at 2. Exporters and
validators SHOULD warn above this length; encryptors MUST NOT refuse a cryptoconf for this reason
alone.

### 6.3 Single key cipher layer

```
function encrypt_key_through_single_layer(default_keychain_uid, key_bytes,
                                          key_cipher_layer, cryptainer_metadata, F) -> dict
    algo = key_cipher_layer["key_cipher_algo"]

    if algo == "[SHARED_SECRET]":                                  # §6.4
        shard_confs = key_cipher_layer["key_shared_secret_shards"]
        n = len(shard_confs)
        k = key_cipher_layer["key_shared_secret_threshold"]
        if not (0 < k <= n): validation error
        shards = split_secret_into_shards(key_bytes, shard_count=n, threshold_count=k)
        shard_ciphertexts = []
        for (shard, shard_conf) in zip(shards, shard_confs):      # shard i -> i-th shard conf
            shard_bytes = S_F(shard)                               # J: "[i, {"$binary": ...}]"
            shard_ciphertexts.append(
                encrypt_key_through_multiple_layers(default_keychain_uid, shard_bytes,
                                                    shard_conf["key_cipher_layers"],
                                                    cryptainer_metadata, F))  # recursion, same F
        return {"shard_ciphertexts": shard_ciphertexts}

    elif algo is a symmetric cipher algo:                          # §6.4
        sub_symkey = generate_symkey(algo)
        key_cipher_layer["key_ciphertext"] = encrypt_key_through_multiple_layers(
                default_keychain_uid, S_F(sub_symkey),
                key_cipher_layer["key_cipher_layers"], cryptainer_metadata, F)  # recursion, STORED IN PLACE
        if F != "json":
            key_cipher_layer["key_ciphertext_format"] = F          # this sub-chain's own field
        return encrypt_bytestring(key_bytes, cipher_algo=algo, key_dict=sub_symkey)   # one-shot cipherdict

    else:                                                          # asymmetric algo
        keychain_uid = key_cipher_layer.get("keychain_uid") or default_keychain_uid
        return encrypt_key_with_asymmetric_cipher(algo, keychain_uid, key_bytes,
                                                  key_cipher_layer["key_cipher_trustee"],
                                                  cryptainer_metadata, F)
```

An unknown `key_cipher_algo` is an error (assertion in the Python code).

### 6.4 Notes on shared secrets and symmetric sub-keys

- **Shared secret**: the *current* key bytes (the serialized symkey, or an already-wrapped
  serialized cipherdict if the shared secret is not the first layer) are split into n shards; each
  shard goes through its own chain of key cipher layers, typically one trustee per shard. The
  resulting cipherdict `{"shard_ciphertexts": [...]}` keeps the order of
  `key_shared_secret_shards`. Shard *i* (index i, 1-based) MUST be encrypted with the *i*-th
  shard conf. Shards SHOULD be protected by different trustees: whoever can decrypt two shards
  counts twice towards the threshold. Exporters and `cryptoconf validate` SHOULD warn when the keys
  of one shard (those of every asymmetric layer of its chain, nested layers included) are all keys
  of another shard of the same shared secret, a key being identified as in section 5.3 by its
  trustee, its resolved `keychain_uid` and its algorithm.
- **Symmetric layer**: a fresh sub-symkey encrypts the current key bytes (one-shot cipherdict,
  integrity tag included for AEAD algos, returned up the chain), while the sub-symkey itself is
  protected by the nested `key_cipher_layers`, and its resulting ciphertext is **written into
  the symmetric layer dict itself** (`key_cipher_layer["key_ciphertext"]`), along with its
  `key_ciphertext_format` field when `F` is `"cbor"`. This is the only place, besides payload
  cipher layers, where the core mutates key cipher layers of the cryptainer. The format of this
  sub-chain is read from the symmetric layer's own field, whereas the one-shot cipherdict
  returned up the chain belongs to the enclosing chain; with a single `F` per cryptainer, both
  are equal, but readers MUST honor each field separately.
- Asymmetric layers do not get any extra field: their output only travels up the chain. In
  particular the resolved `keychain_uid` is NOT written into the layer (the decryptor
  re-resolves it the same way: layer's own value, else the cryptainer's `keychain_uid`).

### 6.5 Asymmetric wrapping and the key struct

```
function encrypt_key_with_asymmetric_cipher(cipher_algo, keychain_uid, key_bytes,
                                            trustee, cryptainer_metadata, F) -> dict
    public_key = get_public_key(trustee, key_algo=cipher_algo, keychain_uid=keychain_uid)
    key_struct = {"key_bytes": key_bytes, "cryptainer_metadata": cryptainer_metadata}
    return encrypt_bytestring(S_F(key_struct), cipher_algo=cipher_algo, key_dict={"key": public_key})
```

With `F = cbor`, metadata that WA-CBOR can't encode (e.g. nested deeper than its limit) makes
encryption fail before anything is written.

The key struct embeds the (unencrypted) cryptainer metadata inside every asymmetric
encryption, so that a trustee can see what it is asked to decrypt, and so that readers can detect a
rewritten root `cryptainer_metadata` (§1.3). Its exact format is
mandatory (`KEY_STRUCT_SCHEMA`): a dict with `key_bytes` (bytes) and `cryptainer_metadata`
(dict or null), e.g. with `F = json` (sorted keys):

```json
{"cryptainer_metadata": {"SOME_METADATA": 2726562425242}, "key_bytes": {"$binary": {"base64": "eyJpdiI6...", "subType": "00"}}}
```

Since metadata is repeated in each key struct, large metadata increases the number of
RSA-OAEP chunks accordingly.

**Metadata is final once step 1 ran**: the key structs hold the `cryptainer_metadata` given to step 1,
so an encryptor MUST NOT change, add or remove root `cryptainer_metadata` afterwards (in step 2 or 3,
in the finished cryptainer, or in a later document of a flightbox file), since readers report any
difference from the key structs as tampering (§1.3). Information only known at the end of a recording
(e.g. its duration) belongs to the payload, or to another file.

A trustee asked to decrypt a key struct receives the root `cryptainer_metadata` along the request,
which anyone can rewrite. Trustees and authenticators which show it to an owner approving the
decryption, or log it, SHOULD show the copy of the decrypted key struct instead, and refuse a
request whose metadata differs from it. wacryptolib offers `check_key_struct_metadata()` for this
(module `wacryptolib.trustee`), and its `TrusteeApi` refuses such requests with
`DecryptionIntegrityError` when its `refuse_mismatching_cryptainer_metadata` attribute is set (off by
default, local decryptions checking the metadata themselves). Key structs hold neither the
`cryptainer_uid` nor the position of their layer, so a key ciphertext can still be moved to another
cryptainer (§1.3); binding them would change the format, and is not decided.

When a trustee is asked remotely to decrypt the key struct (revelation requests), the request
data is always the **Extended JSON** serialization of the asymmetric cipherdict: `F = json`
key ciphertexts are sent as they are, and `F = cbor` ones are transcoded with `J(parse_C(...))`,
which is lossless. The decrypted key struct returned by the trustee is then parsed in format `F`.

### 6.6 Deep copy without aliasing

The cryptoconf is copied recursively (dicts and lists only; leaves are immutable) **without
preserving aliasing**: if the same sub-tree object is referenced at several places of the
cryptoconf (e.g. one trustee dict, or one shard conf reused twice), each place gets its own
copy in the cryptainer. This matters because the algorithm writes `key_ciphertext` fields into
those sub-trees; with aliasing, one write would overwrite another. Implementations in languages
with value semantics get this for free; others MUST copy explicitly.

### 6.7 Resulting nesting, example

For the cryptoconf:

```
payload_cipher_layers: [
  { payload_cipher_algo: AES_CBC,
    key_cipher_layers: [
      { key_cipher_algo: RSA_OAEP, key_cipher_trustee: T1 },
      { key_cipher_algo: [SHARED_SECRET], key_shared_secret_threshold: 1,
        key_shared_secret_shards: [
          { key_cipher_layers: [ { key_cipher_algo: ECIES_X25519, key_cipher_trustee: T2 } ] },
          { key_cipher_layers: [ { key_cipher_algo: RSA_OAEP,     key_cipher_trustee: T3 } ] } ] } ],
    payload_ciphertext_signatures: [] } ]
```

the payload layer's `key_ciphertext` is, with `F = json` (with `F = cbor`, every `J` below
becomes `C`, and the payload layer gets `key_ciphertext_format: "cbor"`):

```
J({"shard_ciphertexts": [
     J(ECIES_T2( J({"key_bytes": J([1, shard1]), "cryptainer_metadata": M}) )),
     J(RSA_T3(   J({"key_bytes": J([2, shard2]), "cryptainer_metadata": M}) )) ]})
where shard1, shard2 = Shamir split of
     J(RSA_T1( J({"key_bytes": J(symkey), "cryptainer_metadata": M}) ))
```

### 6.8 Order of random draws (informative)

The decryptor can't observe in which order random values were drawn, so this order is not required for
interoperability. Implementations SHOULD nevertheless follow wacryptolib's, which the algorithm of §6.1 to
§6.5 implies, so that a run fed by a deterministic RNG can be compared with another implementation's (the C
implementation's backends are compared that way):

1. the 10 random bytes of `cryptainer_uid` (§3.2);
2. those of the default `keychain_uid`, only when the cryptoconf has none;
3. for each payload layer, in order: its symkey (key, then IV or nonce, §3.3), then its key cipher layers
   in order, each one consuming:
   - asymmetric: `RSA_OAEP`, one 64-byte seed per chunk in chunk order; `ECIES_X25519`, the 32-byte
     ephemeral key; `ML_KEM_768`, the 32 encapsulation bytes (§3.5). wacryptolib draws these inside
     pycryptodome, from its own RNG, so only implementations with an injectable RNG for every draw can
     be compared byte for byte;
   - symmetric: the sub-symkey (key, then IV or nonce), then the draws of its nested key cipher layers;
     the one-shot encryption with the sub-symkey draws nothing;
   - shared secret: the Shamir coefficients of every chunk (§3.7), then the draws of each shard's key
     cipher layers, in shard order.

Steps 2 and 3 draw nothing (signing trustees may, on their side).

---

## 7. Step 2 — Payload encryption

The payload goes through **all** payload cipher layers, in cryptoconf order: layer 1 encrypts
the plaintext, layer 2 encrypts layer 1's raw ciphertext, etc. The final ciphertext is the raw
output of the last layer. MAC tags are **not** appended to the ciphertext: they are stored
separately in `payload_macs` (§8).

Digests are computed along the way:

- `plaintext_digests`: for each algo in `secrets.payload_plaintext_hash_algos`, the hash of the
  whole plaintext → dict `{hash_algo: digest}` (duplicates collapse into a single entry).
- for each payload layer: `payload_digests` = for each algo of its `hash_algos`, the hash of
  that layer's **raw ciphertext output** (including CBC padding, excluding any MAC tag).
- for each payload layer: `payload_macs` = `{}` for `AES_CBC`, `{"tag": tag}` for AEAD algos.

Step 2 MUST run **one cipher context per payload cipher layer over the whole payload**, created
from the layer's symkey (key and nonce or IV) and used for that payload only: one-shot (§7.1) or
streamed (§7.2), the output is the same. A payload MUST NOT be encrypted chunk by chunk with a
one-shot primitive such as `encrypt_bytestring()`: each call would restart the ChaCha20 or EAX
keystream with the same nonce (a keystream reuse, which reveals the XOR of plaintexts and allows
forgeries), restart CBC with the same IV, and give one tag or padding per chunk, which no decryptor
expects. Implementations which encrypt payloads in chunks MUST therefore provide a streaming
encryptor (§7.2). In general, a symkey and its nonce or IV encrypt a single message, payload or
key bytes.

### 7.1 One-shot mode (`encrypt_data`)

```
current = payload_plaintext
ciphertext_integrity_tags = []
for extract in secrets.payload_cipher_layer_extracts:
    cipherdict = encrypt_bytestring(current, extract.cipher_algo, extract.symkey)
    ciphertext = cipherdict.pop("ciphertext")
    ciphertext_integrity_tags.append({
        "payload_macs":    cipherdict,                                   # what remains: {} or {"tag": ...}
        "payload_digests": {a: hash(a, ciphertext) for a in extract.hash_algos},
    })
    current = ciphertext
plaintext_digests = {a: hash(a, payload_plaintext) for a in secrets.payload_plaintext_hash_algos}
cryptainer["payload_ciphertext_struct"] = {"ciphertext_location": "inline", "ciphertext_value": current}
```

### 7.2 Streaming mode (`PayloadEncryptionPipeline`)

For large payloads (video recordings...), payload layers are chained as streaming nodes, and
the final ciphertext is written to an output stream (typically the offloaded payload file).

Each node keeps: its cipher context, hashers for its ciphertext digests, and for block ciphers
(`AES_CBC`, block size 16) a remainder buffer.

```
node.encrypt(data):
    if block cipher:
        buffer = remainder || data
        aligned = largest prefix of buffer whose length is a multiple of 16
        remainder = rest
        data = aligned
    if data is empty: return b""
    ct = cipher.encrypt(data); update ciphertext hashers with ct; return ct

node.finalize():
    if block cipher:
        ct = cipher.encrypt(PKCS7_pad(remainder, 16)); update hashers; remainder = b""
        return ct
    return b""                         # stream ciphers: nothing pending; tag computed now

pipeline.encrypt_chunk(chunk):
    update plaintext hashers with chunk
    for node in nodes: chunk = node.encrypt(chunk)
    output.write(chunk)

pipeline.finalize():
    pending = b""
    for node in nodes:
        ct = (node.encrypt(pending) if pending else b"") + node.finalize()
        pending = ct
    output.write(pending); output.flush()

pipeline.get_payload_integrity_tags():
    return {
      "plaintext_digests": {algo: digest},
      "ciphertext_integrity_tags": [ {"payload_macs": {} or {"tag": ...},
                                      "payload_digests": {algo: digest}} for each node ],
    }
```

Chunk sizes are free (CPython uses 1 MiB). The output MUST be byte-identical to the one-shot
mode for the same symkeys. Asymmetric algos are not streamable and are invalid as
`payload_cipher_algo`.

In streaming mode, the cryptainer's `payload_ciphertext_struct` is set right after step 1 to
the offloaded marker `{"ciphertext_location": "offloaded"}` (§9.2). An implementation MAY also
dump this unfinished cryptainer (state `STARTED`) as a temporary file, as a savegame in case
the stream is interrupted before finalization.

### 7.3 Streaming and output rules

- Chunks of any size are accepted, an **empty chunk being a no-op**; chunk boundaries never change the
  output. A payload of zero bytes (no chunk, or only empty ones) is legal and gives the ciphertext of
  §3.4 for an empty plaintext.
- An inline empty ciphertext is written as an empty byte string (`"base64": ""` in Extended JSON).
- Chunks are refused after finalization, and finalization happens once. After any failure, the
  encryptor MUST NOT produce a finished cryptainer (the C one enters a failed state, rejecting every
  further call). A chunk or a finalization refused because the cryptainer is already finished is not
  such a failure: it SHOULD leave the finished cryptainer usable (the C encryptor reports a wrong
  state and can still write it), since its payload ciphertext may already be stored.
- **Offloaded output**: the payload file is named after the **final** cryptainer file name (§9.2), whose
  caller-given part is in Unicode NFC (rule 14 of §11.1). The
  final cryptainer file MUST be written only once the payload file is complete, so that a listed
  cryptainer never points to a partial payload. CPython creates the payload file first, writes an
  optional savegame cryptainer under the final name plus `~` (e.g. `x.crypt.json~`, ignored by
  cryptainer listings), then the final cryptainer, and deletes the savegame. If encryption fails
  before streaming starts, it deletes the payload file and savegame it created; implementations SHOULD
  likewise delete the partial files they created on any failure, unless they deliberately keep the
  savegame for recovery.
- A final cryptainer file name MUST NOT end with `~`: it would be taken for the savegame of another
  cryptainer, and its payload file would be the one of the cryptainer named without this suffix.
  wacryptolib's streaming pipeline refuses such names with a `ValueError`, before creating any file.
- **Flightbox file output** (third layout, §9.2): the cryptainer and its ciphertext are streamed into a
  single append-only file, `<basename>.flightbox~`, renamed to `<basename>.flightbox` after finalization.
  The `STARTED` cryptainer (the head) is written and committed to the storage device before the first
  ciphertext chunk, each chunk of ciphertext is appended as it is produced, and the `FINISHED` cryptainer
  (the tail) is appended at finalization. Its rules are in `docs/specifications/flightbox_file_format.md`
  (section 5). wacryptolib writes it, and so do the C, Rust and Go libraries and, through the Rust library,
  the bindings, following the profile of section 11 of that document: a third creation call writing to a
  destination that commits, at most one chunk per chunk call and one at finalization, WA-CBOR documents
  only, the same random draws as an offloaded encryptor, and the `~` name and the rename left to the layer
  owning the file (§10.2 to §10.5).

---

## 8. Step 3 — Authentication data and finalization

```
function add_authentication_data_to_cryptainer(cryptainer, payload_integrity_tags, signature_policy)
    default_keychain_uid = cryptainer["keychain_uid"]

    if payload_integrity_tags.plaintext_digests is not empty:
        inject_digests_and_signatures(cryptainer["payload_plaintext_signatures"],
                                      payload_integrity_tags.plaintext_digests, ...)

    for (layer, tags) in zip(cryptainer["payload_cipher_layers"],
                             payload_integrity_tags.ciphertext_integrity_tags):
        assert layer["payload_macs"] is null
        layer["payload_macs"] = tags.payload_macs
        inject_digests_and_signatures(layer["payload_ciphertext_signatures"],
                                      tags.payload_digests, ...)

    cryptainer["cryptainer_state"] = "FINISHED"


function inject_digests_and_signatures(signature_confs, payload_digests,
                                       default_keychain_uid, signature_policy)
    for conf in signature_confs:
        conf["payload_digest_value"] = payload_digests[conf["payload_digest_algo"]]   # always set
        if signature_policy == SKIP_SIGNING: continue
        try:
            keychain_uid = conf.get("keychain_uid") or default_keychain_uid
            conf["payload_signature_struct"] = trustee(conf["payload_signature_trustee"])
                    .get_message_signature(keychain_uid, message=conf["payload_digest_value"],
                                           signature_algo=conf["payload_signature_algo"])   # §4
        except error:
            if signature_policy == ATTEMPT_SIGNING: log a warning, leave the struct absent
            else: raise                                                    # REQUIRE_SIGNING
    assert the set of digest algos seen == set(payload_digests keys)
```

Signature policies: `SKIP_SIGNING`, `ATTEMPT_SIGNING` (default in CPython), `REQUIRE_SIGNING`.
A constrained device without access to signing trustees SHOULD use `SKIP_SIGNING` (digests are
still stored) or a cryptoconf without signature confs.

`payload_digest_value` is stored in clear whatever the policy: for the confs of
`payload_plaintext_signatures`, it discloses a digest of the plaintext (§1.3).

An implementation that computes no digests at all (like the C one) MUST reject, at validation time
(§5.2), every cryptoconf with a non-empty `payload_plaintext_signatures`, `payload_ciphertext_signatures`
or `payload_signatures` list: silently dropping signature confs would alter the requested protection, and
leaving them without `payload_digest_value` would give cryptainers whose integrity can't be checked
against the requested digests (`SKIP_SIGNING` still stores them, rule 10 of §11.1). With only empty
signature lists, step 3 reduces to setting `payload_macs` and `cryptainer_state`, and the lists stay empty
in the cryptainer.

---

## 9. Output: the cryptainer

### 9.1 Fields

A finished cryptainer contains everything from the (normalized) cryptoconf plus:

| Location | Field | Value |
|---|---|---|
| root | `cryptainer_format` | `"cryptainer_1.0"` |
| root | `cryptainer_uid` | fresh UUID0 |
| root | `keychain_uid` | cryptoconf's `keychain_uid`, else a fresh UUID0 (always present) |
| root | `cryptainer_state` | `"STARTED"` after step 1, `"FINISHED"` after step 3 |
| root | `cryptainer_metadata` | the metadata dict, or null |
| root | `payload_ciphertext_struct` | inline or offloaded struct (§9.2) |
| payload layer | `key_ciphertext` | bytes (§6.2) |
| payload layer | `key_ciphertext_format` | `"cbor"`, only for WA-CBOR key ciphertexts (absent means `"json"`, §2) |
| payload layer | `payload_macs` | `{}` or `{"tag": bytes}` |
| payload layer | `payload_ciphertext_signatures` | legacy `payload_signatures` renamed |
| symmetric key layer | `key_ciphertext` | bytes: the protected sub-symkey (§6.4) |
| symmetric key layer | `key_ciphertext_format` | `"cbor"`, only for WA-CBOR key ciphertexts (absent means `"json"`, §2) |
| each signature conf | `payload_digest_value` | bytes |
| each signature conf | `payload_signature_struct` | `{"signature_value": bytes, "signature_timestamp_utc": int}`, if signed |

The cryptainer is serialized either with `J()` (§2) into a UTF-8 Extended JSON file, or in
WA-CBOR (`docs/specifications/wa_cbor_document_format.md`). Writers SHOULD name the file
`<something>.crypt.json` (Extended JSON) or `<something>.crypt.cbor` (WA-CBOR), with these
suffixes in lowercase. The legacy `<something>.crypt` suffix of earlier releases (always Extended
JSON) SHOULD NOT be used for new files. The `<something>` part of a new file name is converted to Unicode NFC
(rule 14 of §11.1). Readers MUST recognize all three suffixes, `.crypt.json`,
`.crypt.cbor` and `.crypt`, in any letter case (rule 14 of §11.1), and SHOULD check that the
content matches the format given by the suffix. The file format says nothing about the key
ciphertext format: e.g. a `.crypt.json` file may hold `"cbor"` key ciphertexts, and converting a
cryptainer between file formats leaves its key ciphertexts and their `key_ciphertext_format`
fields unchanged. `key_ciphertext_format` is not allowed in cryptoconfs.

### 9.2 Payload ciphertext location

- **Inline**: `"payload_ciphertext_struct": {"ciphertext_location": "inline", "ciphertext_value": <bytes>}`;
  the ciphertext is base64-embedded in the JSON.
- **Offloaded**: `"payload_ciphertext_struct": {"ciphertext_location": "offloaded"}` exactly
  (no other key), and the raw final ciphertext bytes are stored in a sibling file named
  `<cryptainer filename>.payload` (e.g. `20261111_184000_video.mp4.crypt.json` and
  `20261111_184000_video.mp4.crypt.json.payload`, or `20261111_184000_video.mp4.crypt.cbor` and
  `20261111_184000_video.mp4.crypt.cbor.payload`; legacy cryptainers have a `.crypt.payload` file).
- **Flightbox file**: a third layout, where the cryptainer documents, with the offloaded marker above, and
  the raw ciphertext are held together in a single file named `<basename>.flightbox` (e.g.
  `20261111_184000_video.mp4.flightbox`), a CBOR sequence made of a label, the `STARTED` cryptainer, the
  ciphertext in chunks, then the `FINISHED` cryptainer. Its last complete document is the cryptainer. It is
  specified in `docs/specifications/flightbox_file_format.md`. wacryptolib writes and reads this layout; the
  C, Rust and Go libraries and the bindings write it (section 11 of that document), and leave reading it to
  wacryptolib. Its documents are always WA-CBOR.

`payload_ciphertext_struct` MUST NOT stay null in a persisted cryptainer.

### 9.3 Abridged example

Output of `ports/reimplementations/micropython/main.py` (single `CHACHA20_POLY1305` layer wrapped with `RSA_OAEP` by an
`authenticator` trustee), before payload encryption, with base64 shortened and the generated
UUIDs replaced by illustrative values:

```json
{
  "cryptainer_format": "cryptainer_1.0",
  "cryptainer_metadata": {"SOME_METADATA": 2726562425242},
  "cryptainer_state": "STARTED",
  "cryptainer_uid": {"$uuid": "0f2b6e5a1c9d4a0b8e7f6a5b4c3d2e1f"},
  "keychain_uid": {"$uuid": "0f2b6e5a1c9e7c1d2e3f4a5b6c7d8e9f"},
  "payload_cipher_layers": [
    {
      "key_cipher_layers": [
        {"key_cipher_algo": "RSA_OAEP",
         "key_cipher_trustee": {"keystore_uid": "5e840838-7532-4b32-ba72-ccd17f7c923a", "trustee_type": "authenticator"},
         "keychain_uid": "acd7f9f7-849b-44af-9765-9d4913b7f8dd"}
      ],
      "key_ciphertext": {"$binary": {"base64": "eyJjaXBoZXJ0ZXh0X2NodW5rcyI6IFt7IiRiaW5hcnkiOi...", "subType": "00"}},
      "payload_cipher_algo": "CHACHA20_POLY1305",
      "payload_ciphertext_signatures": [],
      "payload_macs": null
    }
  ],
  "payload_ciphertext_struct": null
}
```

(UUIDs are shown as plain strings for brevity: the demo passes UUID values, as every cryptoconf MUST,
serialized as `{"$uuid": ...}`.) Decoding the base64 of `key_ciphertext` yields
`{"ciphertext_chunks": [{"$binary": ...}, ... 256-byte chunks ...]}`.

After step 2 and 3: `cryptainer_state` becomes `"FINISHED"`, `payload_macs` becomes `{"tag": <16 bytes>}`, and
`payload_ciphertext_struct` holds the inline or offloaded struct.

---

## 10. Platform utilities interface (dependency injection)

The core (`FlightBox`) only calls these members of its `FlightboxUtilities` object:

| Member | Contract |
|---|---|
| `logger` | Debug logger. |
| `SUPPORTED_SYMMETRIC_CIPHER_ALGOS` | Algo names routed to the "symmetric layer" branch (CPython: `AES_CBC`, `AES_EAX`, `CHACHA20_POLY1305`). |
| `SUPPORTED_ASYMMETRIC_CIPHER_ALGOS` | Algo names allowed in the asymmetric branch (CPython: `ECIES_X25519`, `ML_KEM_768`, `RSA_OAEP`). |
| `MAX_SHARED_SECRET_SHARD_COUNT` | Maximum number of shards of a shared secret layer, an int of at most 30 (§3.7; CPython and MicroPython: 30), read by the core when it validates the cryptoconf, before any random draw. |
| `raise_validation_error(msg)` | MUST raise (never return). |
| `dump_to_json_bytes(data)` | §2 (`J`). |
| `dump_to_cbor_bytes(data)` | §2 (`C`), needed only for `F = cbor`. |
| `generate_uuid0()` | §3.2. |
| `split_secret_into_shards(secret, shard_count, threshold_count)` | §3.7, returns list of `(index, bytes)`. |
| `generate_symkey(cipher_algo)` | §3.3. |
| `get_public_key(trustee, key_algo, keychain_uid)` | §5.3, returns an opaque public key accepted by `encrypt_bytestring`. |
| `encrypt_bytestring(plaintext, cipher_algo, key_dict)` | One-shot encryption, symmetric (key_dict = symkey) or asymmetric (key_dict = `{"key": public_key}`); MUST return a **cipherdict** (§3.4, §3.5). The core uses it for key wrapping only, each symkey once; payloads use the cipher contexts of step 2 (§7). |

A reimplementation in another language SHOULD keep this split: a small, auditable, portable
core, and a platform layer for crypto, JSON, randomness and key retrieval.

### 10.1 Current MicroPython profile

`ports/reimplementations/micropython/` implements step 1, and step 2 without digests, with:

- symmetric: `CHACHA20_POLY1305` (pure-Python RFC 8439 AEAD, vendored from wacryptolib) and `AES_CBC`
  (via `pyaes`), as symmetric key cipher layers, and as payload ciphers, for which step 1 generates
  the symkeys; no `AES_EAX`; asymmetric: `RSA_OAEP` (via `pkcs1`, SHA-512) and
  `ECIES_X25519` (pure-Python HPKE seal); no `ML_KEM_768`;
- every random draw (symkeys, nonces and IVs, UUID random bits, Shamir coefficients, HPKE ephemeral keys,
  RSA-OAEP seeds) goes through `_get_random_bytes()`, which conditions `os.urandom()`: each 32-byte block
  of output is the SHA-256 of a fresh 64-byte sample, enough for a generator giving at least 5 bits of
  min-entropy per byte; its first call runs a startup test, and a sample equal to the previous one, or
  all zeros, raises `RandomnessError`. The conditions of §3.1 on the board's generator still apply
  (e.g. RF or bootloader entropy enabled on ESP32 boards);
- step 2 streamed by `PayloadEncryptor` (`src/cryptainer/payload_encryption.py`), with one cipher
  context per payload cipher layer (§7): `encrypt(chunk)`, then `finalize()` giving the last bytes and
  the `payload_macs` of each layer, which `apply_payload_macs()` writes into the cryptainer; chunks must be
  `bytes`, `bytearray` or `memoryview` (an empty one being a no-op), any other chunk (an int, a list, `None`,
  a `str`) being refused with `PayloadEncryptionError` before any layer is fed; it refuses calls after
  finalization or after a failure, such a refusal included, and digests (only needed for signatures);
  `FlightboxUtilitiesImpl.encrypt_bytestring()` refuses a symmetric key and nonce or IV it already
  used, so that it can't encrypt a payload chunk by chunk;
- since the port can't carry signatures, its cryptainers are never authentic (§1.3), and an
  `AES_CBC`-only payload chain would not even be integrity-protected: cryptoconfs of the port SHOULD
  use `CHACHA20_POLY1305` for payloads, as its demo `main.py` does;
- trustees: `authenticator` only, public keys provided as an in-memory dict
  `{keystore_uid: {keychain_uid: {"n": int, "e": int, "x25519": bytes(32)}}}`;
- inputs validated upfront by `ValidatingFlightBox` (`src/cryptainer/input_validation.py`), before any
  random draw: the cryptoconf against the grammar of §5 and the subset implemented by the port, the nesting
  depths (key cipher layers up to 8 levels, metadata up to 63), the metadata, and the availability and the
  constraints of every public key; errors are subclasses of `FlightboxError` (`InvalidInputError`,
  `UnsupportedFeatureError`, `NestingTooDeepError`, `MissingPublicKeyError`, `KeyConstraintError`,
  `RandomnessError`, and `PayloadEncryptionError` for the misuses and failures of step 2), itself a `RuntimeError`
  for compatibility with earlier versions of the port; inputs nested beyond these limits, whatever their depth
  (cyclic metadata included), are refused with `NestingTooDeepError`, never with a recursion error, and the validation and the copies of the inputs walk the metadata with explicit stacks, so
  that the stack they use doesn't grow with its depth (small board stacks accept metadata of the maximum depth);
- no bound on the total size of the key ciphertexts, which §5.2 asks of encryptors accepting untrusted cryptoconfs:
  as in the C, Rust and Go ports (§10.6), the cryptoconf is trusted, being given by the integrator, so that chained
  `RSA_OAEP` layers or large metadata, copied into each asymmetric key struct (§6.5), may exhaust the heap of a
  board after random draws;
- symkeys and the `secrets` structure stay in memory only, but are not wiped after use (rule 12 of §11.1): Python
  `bytes` can't be overwritten in place, so that they stay in memory until garbage collected, as do the key
  schedules of the cipher contexts of step 2;
- the metadata given to `generate_cryptainer_base_and_secrets()` is final (§6.5): integrators MUST NOT
  change the `cryptainer_metadata` of the cryptainer afterwards;
- every text string of the cryptoconf and of the metadata (keys and values, at any depth) checked to be a
  sequence of Unicode scalar values (§5.4) by `ValidatingFlightBox`, before any random draw, by validating
  the UTF-8 bytes of `str.encode()` strictly, since MicroPython's `str` doesn't ensure it; integrators MUST
  use it rather than a bare `FlightBox`, after which `FlightboxUtilitiesImpl.dump_to_json_bytes()` refuses
  ill-formed metadata in key structs only, after some random draws, and nothing checks the cryptoconf;
- key ciphertexts in Extended JSON only (`F = json`, no `dump_to_cbor_bytes`); floats, which MicroPython's
  `json.dumps()` may write with too few digits, are refused (`UnsupportedFeatureError`) in the metadata of
  key structs, so integrators SHOULD keep floats out of the `cryptainer_metadata` of this port;
- integers of arbitrary precision required (firmware built with `MICROPY_LONGINT_IMPL_MPZ`, the default
  of most ports): RSA and X25519 arithmetic would silently wrap on 64-bit integers, so importing the
  `cryptainer` package raises `ImportError` on other firmwares; RSA-OAEP takes SHA-512 explicitly, and the
  vendored `pkcs1` resolves its SHA-1 default lazily, so that firmwares without `hashlib.sha1` (no TLS)
  can import it;
- Extended JSON which is **not byte-exact** (accepted deviation from the SHOULD of §2 and from §2.1):
  MicroPython's `json.dumps()` can neither sort keys nor escape non-ASCII characters, so that on
  MicroPython object keys come in the order of the dicts, and non-ASCII characters are written as raw
  UTF-8. The documents remain valid relaxed Extended JSON, read by every decoder, and decryption is not
  affected; only byte comparisons with the output of other implementations are (check 2 of §12.2 does
  not apply to this port, the other checks do). Run on CPython, the same code sorts keys and escapes
  non-ASCII characters. Byte-exact output would take a pure-Python JSON writer, deemed not worth its
  size and slowness on a microcontroller;
- Shamir via a vendored copy of pycryptodome's pure-Python `Shamir`;
- policy choices of the port, enforced by `ValidatingFlightBox`, and confirmed by its maintainers:
  - signatures refused: the `payload_plaintext_signatures`, `payload_ciphertext_signatures` and
    `payload_signatures` lists must be empty (`UnsupportedFeatureError`), since the port computes no digests;
  - errors are `FlightboxError` subclasses, themselves `RuntimeError` (above);
  - key cipher layers nested up to 8 levels, like the C and Rust ports, and metadata up to 63 levels;
  - cryptoconfs of at most 4096 nodes and metadata of at most 65,536 nodes (`MAX_CRYPTOCONF_NODE_COUNT` and
    `MAX_METADATA_NODE_COUNT` of `input_validation.py`), dicts, lists, tuples and values but not dict keys, counted
    as expanded trees, a container counted each time it appears; beyond, `InvalidInputError`, before any other check
    and any random draw. Python inputs can share sub-trees, which the validation, the copies, the JSON writer and the
    cryptainer expand at each reference, so that a few objects can stand for an endless tree (metadata reusing one
    dict twice at each of its 63 levels has 2^62 paths) and make the call hang; the encoded inputs of the other
    ports can't. The count stops as soon as it passes the bound, and descends at most 128 levels like the text
    check, so that cyclic or too deep inputs keep their `NestingTooDeepError`, unless their expansion down to that
    depth passes a bound first;
  - RSA moduli of 2048 to 4096 bits, and public exponents below 2^256, as in device profiles (section 5 of the
    device profile specification), whereas wacryptolib accepts any `3 <= e < n`;
  - metadata made of dicts with `str` keys, lists, `str`, `bytes`, booleans, `None`, UUIDs and integers on
    64 signed bits; floats, tuples, bytearrays and sets are refused (`UnsupportedFeatureError`), since
    MicroPython's `json.dumps()` might write them as invalid or inexact JSON;
  - the root `keychain_uid` of the cryptoconf is optional, but an asymmetric key cipher layer with no
    `keychain_uid` of its own nor at the root is refused (`MissingPublicKeyError`), since the random default
    keychain uid of §6.1 could not match any provisioned public key;
- no digests, signatures, finalization of the cryptainer state nor file output yet (step 3 and the
  output, left to the integrator). §8 therefore does not bind the port: an integrator that finalizes its
  cryptainers implements §8 itself, with no signatures.

### 10.2 C profile

`ports/reimplementations/c-language/` is a portable C99 library implementing steps 1 to 3 for
microcontrollers (its `README.md` documents its API, platform hooks, build options and measured
footprint), with:

- symmetric: `AES_CBC`, `AES_EAX` and `CHACHA20_POLY1305`, for payload encryption (inline or
  offloaded, fed by chunks of any size) and as symmetric key cipher layers; asymmetric: `RSA_OAEP`
  (SHA-512), `ECIES_X25519` and `ML_KEM_768` (both through HPKE seal, §3.5); Shamir shared secrets;
  key cipher layers nested up to a compile-time depth (8 by default);
- input: a **device profile**, a WA-CBOR document holding the cryptoconf and the raw public keys of
  its trustees, decoded within a sub-profile of WA-CBOR and fully validated before any encryption
  (`docs/flightbox_specifications/flightbox_device_profile_specification.md`); profiles are exported
  from a cryptoconf and a keystore pool by `scripts/flightbox/export_device_profile.py`;
- trustees `local_keyfactory`, `authenticator` and `jsonrpc_api`, all resolved to public keys of the
  profile (the device never fetches keys), which makes the root `keychain_uid` of the cryptoconf
  mandatory;
- no signatures: cryptoconfs with non-empty signature lists are rejected, so §8 has no digest
  to compute nor signature to inject;
- two crypto backends producing identical output, Mbed TLS 3.6 (with the vendored mlkem-native for
  `ML_KEM_768`) and wolfCrypt 5.8, all randomness coming from a platform hook;
- document formats chosen at compile time (Extended JSON, WA-CBOR, or both), with one format per
  cryptainer: the cryptainer file format and the key ciphertext format `F` of every layer are the
  same, so WA-CBOR cryptainers carry `key_ciphertext_format: "cbor"` on every payload layer and
  symmetric key layer (§2). A WA-CBOR-only build is a single-serialization device, as §2 allows;
- in builds with WA-CBOR, the flightbox file layout (§9.2) through
  `wa_cryptainer_encryptor_create_flightbox_file()`, writing to a `wa_flightbox_file_sink_t` whose `write`
  and `commit` callbacks are both required: the library commits after the label and head, and after the
  tail, and frames each chunk without a buffer of the chunk size. Naming the file (`~`, rename) is left to
  the caller, as the host tool does (section 11 of `docs/specifications/flightbox_file_format.md`).

### 10.3 Rust profile

`ports/reimplementations/rust/` is a cargo workspace implementing steps 1 to 3 in memory-safe Rust, for
microcontrollers and hosts alike (its `README.md` documents its API, platform hooks, cargo features
and measured footprint). It has the feature set of the C profile (§10.2), and the same input, a
device profile, with the same validation rules and error names. What differs:

- a `no_std` core crate, without `unsafe` code nor cryptographic dependency, holding the algorithm,
  both codecs and the composite constructions (padding, CMAC, EAX, OAEP, HKDF, HPKE, Shamir) over a
  public crypto backend trait, which products implement to drive a hardware AES;
- two crypto backends producing identical output: the RustCrypto crates, in pure Rust (default), and
  wolfCrypt 5.8 through FFI bindings; all randomness comes from a platform hook;
- under the same random bytes and clock, cryptainers byte-identical to those of the C library, which
  the interoperability tests check between every pair of builds;
- document formats chosen by cargo features (Extended JSON, WA-CBOR, or both), with one format per
  cryptainer as in the C profile;
- lifecycle errors of the C API (a chunk after finalization, a missing payload sink) made impossible
  at compile time; allocation failures of small internal buffers abort instead of being reported,
  only caller-sized buffers (inline ciphertexts, decoded inputs) returning an out-of-memory error;
- a key cipher nesting cap and an RSA size limit set at run time (8 and 4096 bits by default);
- in builds with the WA-CBOR feature, the flightbox file layout (§9.2) through
  `CryptainerEncryptor::create_flightbox_file()`, writing to a `CommittingSink` (an `OutputSink` with a
  `commit` operation) of the `no_std` core; as for the other layouts, a chunk after finalization does not
  compile, and dropping the encryptor writes no tail. The host tools name the file (section 11 of
  `docs/specifications/flightbox_file_format.md`).

### 10.4 Go profile

`ports/reimplementations/go/` is a Go module implementing steps 1 to 3 in pure Go (no cgo), for Linux
hosts, gateways and single-board computers, built into static binaries for any `GOOS`/`GOARCH` (its
`README.md` documents its API, platform hooks, limits and platform caveats). It has the feature set of
the C profile (§10.2), and the same input, a device profile, with the same validation rules and error
names. What differs:

- crypto from the Go standard library (AES, SHA-2, HMAC, HKDF, X25519, ML-KEM), with ChaCha20 and
  Poly1305 from `golang.org/x/crypto` and the raw RSA operation from `filippo.io/bigmod`; the
  composite constructions (padding, CMAC, EAX, OAEP, HPKE, Shamir) are written in the module, since
  those of the standard library draw their own randomness; all randomness comes from a platform hook
  (`crypto/rand` by default), the ML-KEM encapsulation randomness through
  `crypto/mlkem/mlkemtest.Encapsulate768`;
- under the same random bytes and clock, cryptainers byte-identical to those of the C and Rust
  libraries, which the interoperability tests check between every pair of builds;
- both document formats always available, with one format per cryptainer as in the C profile;
- metadata given as native Go values (`map[string]any` of the sub-profile types) or decoded from
  WA-CBOR; the payload written through `io.Writer`, the cryptainer through `io.WriterTo`;
- lifecycle errors (a write after finalization) reported at run time; allocation failures abort the
  program, as the Go runtime does, an out-of-memory error being only returned beyond an optional cap
  on inline ciphertexts; cryptainer creation is refused in FIPS 140-only mode
  (`GODEBUG=fips140=only`), most of the required algorithms being outside the Go Cryptographic Module;
- secrets cleared after use as far as the runtime allows: the states of standard library ciphers
  can't be wiped, except under `GOEXPERIMENT=runtimesecret` on `linux/amd64` and `linux/arm64`;
  AES is constant-time only on cores with AES instructions;
- a key cipher nesting cap and an RSA size limit set at run time (8 and 4096 bits by default);
- the flightbox file layout (§9.2) through `NewFlightboxFileEncryptor()`, writing to an `io.Writer` with a
  `Sync() error` method, which an `*os.File` is; the file helper `EncryptToFiles()` writes it, with the
  `FlightboxFileLayout`, under the `~` name and renames it without replacing any file (section 11 of
  `docs/specifications/flightbox_file_format.md`).

### 10.5 Bindings over the Rust library

Languages other than Python (wacryptolib), C, Rust and Go create cryptainers through bindings to the Rust library rather than through
their own copy of the algorithm (`ports/bindings/`, whose `README.md` lists them with their shared conventions). A
binding has the feature set and the input of the Rust profile above, and reproduces its bytes: each one replays the
shared golden cases byte for byte under a test-only deterministic generator, and its outputs made with platform
randomness are decrypted by wacryptolib. Errors carry the status names of "Error categories" (section 5).

**TypeScript** (`ports/bindings/typescript/`): the Rust library and its RustCrypto backend compiled to a WebAssembly
module (`wasm32-unknown-unknown`, through `wasm-bindgen`), with a TypeScript API for browsers, Workers, Node.js,
Deno and Bun. What differs from the Rust profile:

- outputs are returned by each call: a chunk call returns the payload ciphertext it produced, as a new
  `Uint8Array`, and finalization returns the rest of it and the cryptainer document; a Web Streams adapter and a
  Node.js file helper are built on these calls;
- a flightbox file (§9.2) is made the same way: `createFlightboxFile()` gives the label and head bytes
  (`flightboxFileHead`), each chunk call the bytes of at most one chunk, and finalization the bytes of the last
  chunk and the tail (`remainingFileBytes`); the caller writes them and commits the file after the head and after
  the tail. The Node.js helper does so (`FileHandle.sync()`); the Web Streams adapter gives the bytes in order but
  commits nothing, which its documentation states;
- all randomness comes from `crypto.getRandomValues` and the clock from `Date.now()`; nothing in the release
  module takes random bytes, a seed or a time;
- metadata is a `CryptainerMetadata`, made from WA-CBOR bytes or from a tree of JavaScript values, and refused
  when it is made if it has a type outside the sub-profile (floats among others);
- a trap of the module (a bug, or an allocation that cannot fail gracefully) leaves its instance unusable, and every
  later call of the page or Worker is refused;
- the module is isolated from nothing in its JavaScript realm: any script of the page can read its memory, or
  replace `crypto.getRandomValues`, so pages should load it from their own origin, under a content security policy,
  preferably in a dedicated Worker; and WebAssembly engines give no constant-time guarantee.

The interoperability suite (see "Interoperability testing") also runs against a 32-bit WebAssembly build of the Rust
host tools (`wasm32-wasip1`, under Node.js's WASI), which puts the 32-bit code paths of the RustCrypto backend,
used by the module and by no native build, through every interop test.

**Java and Swift** (`ports/bindings/native_rust_ffi/`, `ports/bindings/java/`, `ports/bindings/swift/`): one native
library, built from the Rust library, the same RustCrypto backend and a thin crate of its own (`wa_flightbox_ffi`),
under two small language layers. Java reaches it through JNI (Java 11 bytecode, an Android library for API level 24 and
later, and a JAR of desktop natives), Swift through a C ABI and an XCFramework of static libraries (iOS 15 and macOS 12
or later). What differs from the Rust profile:

- outputs are produced by each call, as for TypeScript: a chunk call gives the payload ciphertext it made, and
  finalization the rest of it and the cryptainer document; the Java layer writes the payload ciphertext to the
  `OutputStream` given to `createOffloaded`, during each chunk call and at finalization, and `finalizeCryptainer()`
  returns the document in a `FinishedCryptainer`, only the JNI layer below it returning `byte[]`; the Swift layer
  hands them to a closure or writes them to a `FileHandle`;
- a flightbox file (§9.2) is written to a destination that commits: a `FlightboxFileOutput` in Java (ready-made
  over a `FileChannel` or a `FileOutputStream`, committed with `force(true)`), a `FileHandle` (committed with `synchronize()`) or a write
  closure and a commit closure in Swift. The native library returns the bytes of each call, and the language layer
  writes and commits the label and head before `createFlightboxFile` (Java) or `init(flightboxFile:)` (Swift)
  returns, and the last chunk and the tail at finalization;
- all randomness comes from the operating system (`getrandom`, or `CCRandomGenerateBytes` and `getentropy` on Apple
  platforms) and the clock from the system time; no release library takes random bytes, a seed or a time, a
  deterministic generator existing only in a separate test build, which the release builds are checked not to
  contain;
- metadata is a `CryptainerMetadata`, made from WA-CBOR bytes or from a tree of values of the language that the
  layer encodes, with the types of the sub-profile only;
- the native layer reports every error as a status of "Error categories" (section 5) with the location of the
  faulty item; a Rust panic is caught at the boundary and reported as an internal error, after which the encryptor
  refuses every call, while a second panic during unwinding, or the failure of a small allocation, aborts the
  process;
- calls on one encryptor are serialized by the language layer, a call that still overlaps another gives the
  wrong-state status instead of undefined behaviour;
- an app that links the library statically or through JNI forms a combined work under the licence of this
  repository.

### 10.6 Notes for new reimplementations

A new implementation can be written from this specification, the WA-CBOR specification and, for
embedded inputs, the device profile specification. The table sums up what is fixed by the cryptainer
format, what is left free, and what the C, Rust and Go implementations chose (informative), for the
points where implementations have to decide:

| Topic | Required | Allowed | C choice | Rust choice | Go choice |
|---|---|---|---|---|---|
| Input | a cryptoconf valid per §5.1 and §5.2, validated before any random draw | any transport: Extended JSON or WA-CBOR file, device profile, built-in structure | device profile only | device profile only | device profile only |
| Public keys | §11.2 constraints, lookup of §5.3 | stricter checks (e.g. a maximum RSA size) | device profile rules, RSA ≤ 4096 bits, e < 2^256 | device profile rules, RSA ≤ 4096 bits (run-time limit), e < 2^256 | device profile rules, RSA ≤ 4096 bits (run-time limit), e < 2^256 |
| Subset | rejecting unsupported features at validation time (§5.5) | any subset of algos, trustee types, signatures, formats | no signatures, root `keychain_uid` mandatory | same as C | same as C |
| Key ciphertext format `F` | §2 serializations; field written only for `"cbor"` | one or both of `J`, `C`; one `F` per cryptainer | `F` = file format | `F` = file format | `F` = file format |
| Extended JSON bytes | decodable relaxed Extended JSON (§2) | any key order, any whitespace | byte-exact CPython output (§2.1) | byte-exact CPython output (§2.1) | byte-exact CPython output (§2.1) |
| Key cipher nesting | rejecting too deep cryptoconfs at validation | any cap, at least 8 recommended (§5.2) | 8 (compile-time option) | 8 (run-time limit) | 8 (run-time limit) |
| Key ciphertext size | nothing | a bound on the total key ciphertext size, checked before any random draw (§5.2) | none, the device profile being provisioned by its owner | none, likewise | none, likewise |
| Metadata | map or null, no keyword maps, WA-CBOR depth limit, Unicode scalar values only (§5.4) | refusing floats, datetimes, decimals, bignums | sub-profile types only | sub-profile types only | sub-profile types only, as native Go values |
| Randomness | a CSPRNG for every draw (§3.1) | any draw order | §6.8 order, through one platform hook | §6.8 order with the draw sizes of C, through one platform hook | §6.8 order with the draw sizes of C, through one platform hook |
| UUID0 prefix | 80 random bits | zero prefix without a clock (§3.2) | zero prefix when the clock hook is absent or fails | zero prefix when the clock hook returns none | zero prefix when the clock hook reports no time |
| Payload | inline or offloaded (§9.2), identical streamed and one-shot output | any chunk size, including 0 | both, chunks of any size | both, chunks of any size | both, writes of any size |
| Layouts | inline or offloaded (§9.2); a flightbox file writer follows section 11 of `docs/specifications/flightbox_file_format.md` | the flightbox file layout, WA-CBOR only | inline, offloaded, and flightbox file in builds with WA-CBOR; file naming left to the caller | inline, offloaded, and flightbox file with the WA-CBOR feature; file naming left to the caller | inline, offloaded, flightbox file; file naming by `EncryptToFiles()` |
| Errors | no finished cryptainer, no partial file after a failure (§7.3) | any error representation and precedence | status codes of §5.5, failed state | error kinds named after the C status codes, failed state | error kinds named after the C status codes, failed state |
| Secrets | in memory only (rule 12 of §11.1) | — | wiped through a platform hook | wiped when dropped (`zeroize`) | cleared after use; runtime copies wiped only under `runtime/secret` |

The bindings of section 10.5 are not columns of this table: each one reproduces the Rust choices, whatever the language
of its layer, and a new language is better served by a binding to the Rust library than by a new implementation
when it runs where the library builds and an app can link native code.

Reading the C, Rust or Go sources is not needed, but the test vector generators of the C tree (§12)
are written in Python against wacryptolib and give expected bytes for each primitive; the Rust tree
stores their output as JSON files (`ports/reimplementations/rust/test_vectors/`), which the Go tests read
in place.

### 10.7 Encryptor API across languages

The C, Rust and Go libraries and the TypeScript, Java and Swift bindings give each operation the same name, in the
casing of their language (snake_case with the `wa_` prefix in C, snake_case in Rust, exported CamelCase in Go,
lowerCamelCase in TypeScript, Java and Swift), apart from the idioms listed in the table. Payload ciphertext is
returned by each chunk call and by the finalizing call in TypeScript, and pushed to the destination given at
creation everywhere else. Errors read `WA_STATUS_<NAME>: <description>`, followed by ` (at <location>)` when the
error has a location, and by `: <detail>` when it wraps a detail or a cause (C returns status codes only). This table
is updated in the same change as any operation it names. The MicroPython port is not in the table: it has an API of
its own, the core shared with CPython, called through its `ValidatingFlightBox`, for step 1, and its
`PayloadEncryptor` for step 2, which §10.1 describes.

| Operation | C | Rust | Go | TypeScript | Java | Swift |
|---|---|---|---|---|---|---|
| Load a device profile | `wa_device_profile_load_from_cbor` | `DeviceProfile::load_from_cbor` | `LoadDeviceProfile` | `DeviceProfile.load` | `DeviceProfile.load` | `DeviceProfile(cbor:limits:)` |
| Limits | `WA_MAX_*` macros (compile time) | `EncryptorLimits` | `EncryptorLimits`, `DefaultEncryptorLimits()`, `NewEncryptorLimits(...)` | `EncryptorLimits`, `DEFAULT_ENCRYPTOR_LIMITS` | `EncryptorLimits` | `EncryptorLimits` |
| Limits of a profile | — | `limits()` | `Limits()` | `limits` | `getLimits()` | `limits` |
| Metadata | `wa_value_t` tree | `Value` tree | `map[string]any`, `DecodeMetadataFromCBOR` | `CryptainerMetadata.of(tree)`, `CryptainerMetadata.fromWaCbor(bytes)` | `CryptainerMetadata.of(Map)`, `CryptainerMetadata.fromWaCbor(byte[])` | `CryptainerMetadata(_:)`, `CryptainerMetadata(waCbor:)` |
| Options | `wa_cryptainer_encryptor_options_t` (`document_format`, `platform_hooks`) | `EncryptorOptions` (`document_format`, `payload_processing_slice_size`) | `EncryptorOptions` (`DocumentFormat`, `PayloadProcessingSliceSize`, `Hooks`, `MaxInlineCiphertextSize`) | `documentFormat`, `payloadProcessingSliceSize` | `EncryptorOptions` (`withDocumentFormat`, `withPayloadProcessingSliceSize`) | `EncryptorOptions` (`documentFormat`, `payloadProcessingSliceSize`) |
| Create, inline | `wa_cryptainer_encryptor_create_inline` | `CryptainerEncryptor::create_inline` | `NewInlineEncryptor` | `CryptainerEncryptor.createInline` | `CryptainerEncryptor.createInline` | `CryptainerEncryptor(inline:)` |
| Create, offloaded | `wa_cryptainer_encryptor_create_offloaded` (payload sink) | `CryptainerEncryptor::create_offloaded` (sink) | `NewOffloadedEncryptor` (`io.Writer`) | `CryptainerEncryptor.createOffloaded` | `CryptainerEncryptor.createOffloaded` (`OutputStream`) | `CryptainerEncryptor(offloaded:)` (closure or `FileHandle`) |
| Create, flightbox file | `wa_cryptainer_encryptor_create_flightbox_file` | `CryptainerEncryptor::create_flightbox_file` | `NewFlightboxFileEncryptor` | `CryptainerEncryptor.createFlightboxFile` | `CryptainerEncryptor.createFlightboxFile` | `CryptainerEncryptor(flightboxFile:)` |
| Flightbox file destination | `wa_flightbox_file_sink_t` (`write`, `commit`) | `CommittingSink` (`write`, `commit`) | `io.Writer` with `Sync() error` (an `*os.File`) | none: bytes returned, `flightboxFileHead` at creation | `FlightboxFileOutput` (`write`, `commit`), ready-made over a `FileChannel` or a `FileOutputStream` | `FileHandle` (`synchronize()`), or a write closure and a commit closure |
| Encrypt a chunk | `wa_cryptainer_encryptor_encrypt_chunk` | `encrypt_chunk` | `Write`, `ReadFrom` | `encryptChunk` | `encryptChunk` | `encrypt(chunk:)` |
| Getters | `wa_cryptainer_encryptor_get_document_format`, `wa_cryptainer_encryptor_is_offloaded` | `document_format()`, `is_offloaded()` | `DocumentFormat()`, `IsOffloaded()` | `documentFormat`, `isOffloaded` | `getDocumentFormat()`, `isOffloaded()` | `documentFormat`, `isOffloaded` |
| Is a flightbox file | `wa_cryptainer_encryptor_is_flightbox_file` | `is_flightbox_file()` | `IsFlightboxFile()` | `isFlightboxFile` | `isFlightboxFile()` | `isFlightboxFile` |
| Finalize | `wa_cryptainer_encryptor_finalize_cryptainer` | `finalize_cryptainer` | `FinalizeCryptainer` | `finalizeCryptainer()` | `finalizeCryptainer()` | `finalizeCryptainer()` |
| Finished cryptainer document | `wa_cryptainer_encryptor_write_cryptainer` | `FinishedCryptainer::write_to` | `FinishedCryptainer.WriteTo` | `document` | `toByteArray()`, `writeTo(OutputStream)` | `document`, `write(to:)` |
| Its format and suffix | `wa_cryptainer_encryptor_get_document_format`, `wa_cryptainer_encryptor_get_cryptainer_suffix` | `document_format()`, `cryptainer_suffix()` | `DocumentFormat()`, `CryptainerSuffix()` | `documentFormat`, `cryptainerSuffix` | `getDocumentFormat()`, `getCryptainerSuffix()` | `documentFormat`, `cryptainerSuffix` |
| Payload ciphertext left at finalization | pushed to the sink | pushed to the sink | written to the writer | `remainingPayloadCiphertext` | written to the stream | given to the closure or written to the file |
| Flightbox file bytes left at finalization (last chunk and tail) | pushed to the sink, then committed | pushed to the sink, then committed | written to the writer, then synced | `remainingFileBytes` | written to the output, then committed | written to the handle or closure, then committed |
| Release | `wa_cryptainer_encryptor_destroy`, `wa_device_profile_destroy` | drop | `Close` (encryptor) | `close()` | `close()` | `close()` |
| One call | `wa_cryptainer_encrypt_payload_in_one_call` | `encrypt_payload_in_one_call` | `EncryptPayloadInOneCall` | `encryptPayloadInOneCall` | `CryptainerEncryptor.encryptPayloadInOneCall` | `CryptainerEncryptor.encryptPayloadInOneCall` |
| File helper | — | — | `EncryptToFiles` | `encryptToFiles` (`./node`) | `CryptainerFiles.encryptToFiles` | `CryptainerFiles.encryptToFiles` |
| Layout of the file helper | — | — | `CryptainerLayout`: `InlineLayout`, `OffloadedLayout`, `FlightboxFileLayout` | `layout`: `"inline"`, `"offloaded"`, `"flightboxFile"` | `CryptainerLayout`: `INLINE`, `OFFLOADED`, `FLIGHTBOX_FILE` | `CryptainerLayout`: `.inline`, `.offloaded`, `.flightboxFile` |
| Basename helpers | — | — | `NormalizeCryptainerBasename`, `CryptainerFileName` | `normalizeCryptainerBasename`, `cryptainerFileName` | `CryptainerFiles.normalizeCryptainerBasename`, `CryptainerFiles.cryptainerFileName` | `CryptainerFiles.normalizedCryptainerBasename`, `CryptainerFiles.cryptainerFileName` |
| Flightbox file name | — | — | `FlightboxFileName` | `flightboxFileName` | `CryptainerFiles.flightboxFileName` | `CryptainerFiles.flightboxFileName` |
| Payload file suffix | `WA_OFFLOADED_PAYLOAD_SUFFIX` | `OFFLOADED_PAYLOAD_SUFFIX` | `OffloadedPayloadSuffix` | `OFFLOADED_PAYLOAD_SUFFIX` | `CryptainerEncryptor.OFFLOADED_PAYLOAD_SUFFIX` | `offloadedPayloadSuffix` |
| Flightbox file and temporary suffixes | `WA_FLIGHTBOX_FILE_SUFFIX`, `WA_TEMPORARY_FILE_SUFFIX` | `FLIGHTBOX_FILE_SUFFIX`, `TEMPORARY_FILE_SUFFIX` | `FlightboxFileSuffix`, `TemporaryFileSuffix` | `FLIGHTBOX_FILE_SUFFIX`, `TEMPORARY_FILE_SUFFIX` | `CryptainerEncryptor.FLIGHTBOX_FILE_SUFFIX`, `CryptainerEncryptor.TEMPORARY_FILE_SUFFIX` | `flightboxFileSuffix`, `temporaryFileSuffix` |
| Version | `WA_FLIGHTBOX_VERSION` | `VERSION` | `Version` | `FLIGHTBOX_VERSION` | `FlightboxLibrary.getVersion()` | `FlightboxLibrary.version` |
| Build information | `wa_flightbox_get_build_information()` | `build_information::<B>()` | `GetBuildInformation()` | `getBuildInformation()` | `FlightboxLibrary.getBuildInformation()` | `FlightboxLibrary.buildInformation` |

A flightbox file encryptor reports the WA-CBOR document format, and `isOffloaded` as true, since its documents carry
the offloaded marker; its finished cryptainer gives the tail as its document, and `.flightbox` as its cryptainer
suffix. C has no finished cryptainer object: its encryptor gives the format and this suffix, in every state.
`normalizeCryptainerBasename` also strips a trailing `.flightbox`, in any letter case, and `flightboxFileName`
appends `.flightbox` to the normalized basename. The C and Rust libraries have no file helper: their host tools name
the files (`docs/flightbox_specifications/flightbox_cli_specification.md`, section 3).

The build information holds at least `implementation` (`c`, `rust`, `go`, `typescript`, `java` or `swift`),
`version`, `backend`, `document_formats` and `test_support`, in the casing of each language; the bindings add the
version of the Rust library they wrap, and the `build-info` subcommand of each test driver prints the same fields.
In wacryptolib, `CryptainerEncryptionPipeline.finalize_cryptainer()` is the finalizing call: `finalize()` was removed,
and raises a `RuntimeError` naming `finalize_cryptainer()`; `PayloadEncryptionPipeline.finalize()` and the encryption
nodes keep their name, since they make no cryptainer.

---

## 11. Conformance checklist and pitfalls

### 11.1 General rules

1. Payload layers and key layers are applied **in list order**; the decryptor reverses them.
2. What gets encrypted by key layers is always **serialized bytes** in the key ciphertext format
   `F` (`S_F(symkey)`, `S_F(key_struct)`, `S_F(cipherdict)`, `S_F([index, shard])`, §2), never raw
   key material.
3. Every asymmetric encryption wraps the current bytes in
   `{"key_bytes": ..., "cryptainer_metadata": ...}`; symmetric layers and shared secrets do not.
4. RSA-OAEP uses SHA-512 for both OAEP hash and MGF1, empty label, 60-byte plaintext chunks.
5. Shamir works on the PKCS#7-padded secret, chunk by chunk, with independent random
   coefficients per chunk, over GF(2^128) with big-endian, LSB-is-constant encoding; shard
   indices start at 1; shards are serialized as 2-item arrays, in format `F`.
6. A symmetric key layer stores the protected sub-key in **its own** `key_ciphertext` field.
7. `keychain_uid` resolution: layer/signature-conf value if present (the nil UUID included, §5.1),
   else the cryptainer's root `keychain_uid` (which is generated if the cryptoconf has none, and is
   always written into the cryptainer).
8. `payload_macs` is `null` until finalization, then `{}` (AES_CBC) or `{"tag": ...}`.
9. Payload digests are computed on each layer's raw ciphertext (CBC padding included, MAC tag
   excluded); plaintext digests on the raw plaintext.
10. `payload_digest_value` is stored even when signing is skipped or fails under
    `ATTEMPT_SIGNING`.
11. Sub-trees reused in the cryptoconf MUST be duplicated in the cryptainer (§6.6).
12. Symkeys and the `secrets` structure MUST stay in memory only, and SHOULD be wiped after
    use where the language allows it.
13. Every random value MUST come from a CSPRNG (§3.1), seeded by a physical entropy source on
    microcontrollers, under the conditions of the board (§3.1).
14. The parts of file names chosen by an implementation MUST be lowercase:
    - cryptainer and payload suffixes;
    - extensions, including record extensions taken from a configuration;
    - timestamps;
    - algo names in key file names.

    Parts given by the caller or by a configuration, such as an original media file name or a
    sensor name, MUST be kept as given (e.g. `20261111_184000_FrontCam_cryptainer.mp4.crypt.json`
    for a sensor `FrontCam` recording `.MP4` files, and `IMG_0001.MP4.crypt.json` for a
    user-supplied `IMG_0001.MP4`). Files MUST be opened by their exact names, so that the filesystem
    decides whether letter case matters. Readers MUST recognize the lowercase suffixes, and SHOULD
    compare names like their platform does (ignoring letter case on Windows only). Filesystem
    keystores also accept key files with the legacy uppercase algo names of earlier releases.

    Exception: the extensions that carry the format of a file, i.e. `.crypt`, `.json`, `.cbor`,
    and the suffixes `.crypt.json` and `.crypt.cbor`, MUST be matched in any letter case on every
    platform (e.g. `X.CRYPT.JSON` is an Extended JSON cryptainer, and `conf.CBOR` a WA-CBOR file,
    on Linux too), so that a name means the same file format everywhere. When a tool creates a file
    from a name typed by a user, it SHOULD lowercase such a trailing extension and leave the rest of
    the name untouched (e.g. the output basename `Clip.CRYPT` gives `Clip.crypt.json`, and the
    output file `OTHER.CBOR` is written as `OTHER.cbor`). Library functions given an explicit path
    keep writing to that exact path.

    Unicode form: when a host implementation creates a file whose name comes from a string given by
    the caller, by a configuration or by the name of an input file, it MUST convert that string to
    Unicode Normalization Form C (NFC) before building the name, and before the suffix handling
    above, so that a name has the same bytes on every system (e.g. `Cafe\u0301` in NFD and `Café`
    with U+00E9 both give `Café.mp4.crypt.json` with U+00E9). Only the last path component of a new
    file is converted: paths of existing files and directories, the directory part of output paths,
    and names that are not valid Unicode are used as given, whole. NFKC is not used for names (it is
    the passphrase form), and no string stored inside a cryptainer, a cryptoconf or a keystore is
    converted. Listings return actual file names, and readers MUST NOT rename a file because of the
    normalization form of its name. A cryptainer storage MUST compare names by their NFC forms
    when a requested name matches no listed file exactly (several matches being an error naming
    them), and when it looks for the same basename in another format. The C and Rust core
    libraries, which also target microcontrollers, use the names they are given and contain no
    normalization tables: their host callers (tools, bindings) pass NFC names (see the flightbox CLI
    specification, section 2.5).
15. `key_ciphertext_format` is written next to a `key_ciphertext` only when `F` is `"cbor"`; with
    `F = json`, the cryptainer has no such field at all. An unknown `F` is rejected before any key
    generation.
16. Readers MUST take the key ciphertext format from the `key_ciphertext_format` field of the
    payload layer or symmetric key layer governing the chain (shards inheriting it), and MUST
    NEVER guess it by sniffing bytes; Extended JSON bytes in a `"cbor"` chain, or the reverse, are
    an error.
17. Revelation request data sent to remote trustees is always Extended JSON (§6.5), whatever `F`.

Pitfalls met by the C reimplementation, each of which yields cryptainers that fail to decrypt or
validate if missed:

18. UUIDs are UUID values everywhere (`{"$uuid": ...}`, tag 37), never text, in the cryptoconf as in the
    cryptainer; booleans are not integers (§5.1).
19. The key order of a structure differs between `J` (code point order) and `C` (encoded-bytes
    order, shorter keys first); a generic CBOR or JSON library with "canonical" options may implement
    another order (§2.1, §2.2).
20. The key struct is a map in both formats, and a shard is a 2-item **array** `[index, bytes]` in
    both, never a map nor a pair of separate fields.
21. RSA-OAEP chunk ciphertexts are exactly `k` bytes, left-padded with zeros when the integer is
    shorter; bignum libraries often drop those zeros.
22. The EAX counter spans the full 128-bit block (§3.4); the HPKE nonce of the single `Seal` is
    `base_nonce` itself; the ML-KEM shared secret is used without any KDF step around it (§3.5).
23. Shamir field elements are big-endian, not GCM bit-reflected; the shard index is the field
    element with integer value i (§3.7).
24. In a symmetric key layer, the fresh sub-symkey encrypts the **current key bytes** (the one-shot
    cipherdict going up the chain), while `S_F(sub-symkey)` goes through the **nested** layers into the
    layer's own `key_ciphertext`; swapping the two roles, or reusing an enclosing symkey, breaks
    decryption (§6.3, §6.4).
25. Validation, including key checks, metadata checks and nesting caps, is complete before the first
    random draw and before any file is created (§5.2), except for the keys which can only be resolved
    lazily, listed in §5.2 for the reference (remote, generated on demand, or depending on a drawn root
    `keychain_uid`); a failure afterwards leaves no finished cryptainer and no partial file (§7.3).
26. In offloaded mode, the payload file is complete before the final cryptainer file is written, and
    is named after that final file name, temporary names excluded (§7.3, §9.2).
27. The output fields of a cryptainer (`key_ciphertext`, `key_ciphertext_format`, `payload_macs`,
    `payload_digest_value`, `payload_signature_struct`, root identifiers and state) are not allowed in
    a cryptoconf, which is validated with unknown keys rejected.
28. Step 2 runs one cipher context per payload cipher layer over the whole payload; a payload is never
    encrypted chunk by chunk with a one-shot primitive, which would reuse the nonce or IV of the
    layer's symkey (§7).
29. A flightbox file writer (§9.2) commits the label and head before accepting any ciphertext, writes at
    most one chunk per chunk call and one at finalization, each header in its shortest form and announcing
    exactly the bytes that follow, makes no random draw that an offloaded WA-CBOR encryptor would not make,
    checks the sizes of the head and the tail before writing anything, and writes nothing after a failure
    (section 11.1 of `docs/specifications/flightbox_file_format.md`).

### 11.2 Key and parameter constraints per algorithm

Reference: CPython `src/wacryptolib/` (`keygen.py`, `cipher.py`, `signature.py`,
`trustee.py`, and both crypto backends `_crypto_backend/pycryptodome.py` and
`_crypto_backend/fallback/`). "Checked by" says where a cryptainer violating the constraint
gets rejected. A reimplementation MUST stay within these bounds, even where the reference only
enforces them through the underlying library: a value accepted by one backend but not the
other is not portable.

#### Symmetric key dicts (payload layers and symmetric key layers)

| Algo | Key dict | `key` | IV / nonce | Tag | Checked by |
|---|---|---|---|---|---|
| `AES_CBC` | `{"key": bytes, "iv": bytes}` | **exactly 32 bytes** (AES-256) | `iv`: exactly 16 bytes | none | `_check_symmetric_key_length_bytes()` (≥ 32 bytes) + AES itself (16/24/32 bytes only); IV length by the cipher of both backends |
| `AES_EAX` | `{"key": bytes, "nonce": bytes}` | **exactly 32 bytes** (AES-256) | `nonce`: any **non-empty** length is accepted; 16 bytes are generated and SHOULD be used | 16 bytes | same key checks; empty nonce rejected by both backends |
| `CHACHA20_POLY1305` | `{"key": bytes, "nonce": bytes}` | **exactly 32 bytes** | `nonce`: **exactly 12 bytes** (RFC 8439) | 16 bytes | `_check_symmetric_key_length_bytes()`; pycryptodome would also accept 8-byte (original ChaCha20) and 24-byte (XChaCha20) nonces, but the fallback backend only accepts 12, so only 12 is portable |

Notes:

- The ≥ 32-byte rule (`_check_symmetric_key_length_bytes`) applies at both encryption and
  decryption, so AES-128/192 keys are rejected: in practice every symmetric key is 32 bytes.
  (Its error message wrongly says "32 bits"; the check is on bytes.)
- Key dicts are validated at decryption by `check_symkey_dict_sanity()`: the fields above
  MUST be bytes, and extra fields are tolerated but ignored. Encryptors MUST NOT add extra
  fields.
- Each `(key, iv/nonce)` pair MUST be freshly generated and used for exactly one encryption
  (one payload layer, or one key wrap). This is essential for the stream ciphers: reusing a
  ChaCha20 or EAX nonce with the same key breaks confidentiality and authenticity.
- There is no AAD/header for any of them, and the tag is always 16 bytes (never truncated).

#### Asymmetric public keys (key cipher layers)

| Algo | Public key | Constraints | Ciphertext sizes | Checked by |
|---|---|---|---|---|
| `RSA_OAEP` | RSA public key `(n, e)`; PEM `SubjectPublicKeyInfo` in CPython | modulus **≥ 2048 bits**; `n` odd and ≥ 3, `e` odd, `3 ≤ e < n`, `gcd(n, e) = 1` (generated keys use `e = 65537`; an even `e` matches no private key, so what it encrypts could never be decrypted); device profiles and the MicroPython port also require `e < 2^256` (device profile specification §5), while wacryptolib keeps `3 ≤ e < n` | each chunk is exactly `k` bytes, `k` = modulus byte length (256 for RSA-2048); plaintext chunks ≤ 60 bytes, well under the OAEP-SHA-512 limit of `k − 130` bytes (126 for RSA-2048) | `_check_asymmetric_key_length_bits()` at encryption; public numbers on key import (pycryptodome `construct()`, fallback `_check_rsa_public_numbers()`), and all of them, `e` odd included, before encrypting (`_check_rsa_encryption_key()`) |
| `ECIES_X25519` | X25519 public key, 32 raw bytes (RFC 7748); PEM `SubjectPublicKeyInfo` with OID 1.3.101.110 and no parameters in CPython | must be on **Curve25519** (an Ed25519 or NIST-curve key is rejected); **low-order points rejected**: u ∈ {0, 1, the two order-8 points, p−1}, including their non-canonical encoding u + p (u + 2p is not a distinct 32-byte encoding, since RFC 7748 masks bit 255); when importing a key, wacryptolib clears bit 255 and reduces u ≥ p mod p, but encryptors working on raw keys (device profiles, the C, Rust, Go and MicroPython ones) MUST reject non-canonical keys (bit 255 set, or u ≥ p), as the device profile specification §5 requires; keys exported by wacryptolib are always canonical; the sealing also fails if the X25519 shared secret is all zeros | `kem_ciphertext`: 32 bytes; `ciphertext`: plaintext length + 16 | `_check_x25519_key()` at encryption; import functions and HPKE layer of both backends |
| `ML_KEM_768` | ML-KEM public (encapsulation) key, PEM `SubjectPublicKeyInfo` | parameter set **exactly ML-KEM-768** (FIPS 203): ML-KEM-512 and ML-KEM-1024 keys are rejected; if a private key is given, its public part is used | encapsulation key: 1184 bytes; `kem_ciphertext`: 1088 bytes; `ciphertext`: plaintext length + 16 | `check_pq_key_algo()` at import and encryption; pycryptodome only (no fallback) |

The key generation rules of `keygen.py` for trustees match these bounds: RSA keys of 2048
bits by default (`key_length_bits`, minimum 2048), X25519 keys from 32 random bytes, ML-KEM-768
keys with the fixed parameter set.

#### Signature keys (trustee side, for reference)

Signing happens on trustees (§4), but an encryptor relying on a local signer MUST respect:

| Algo | Key | Constraints |
|---|---|---|
| `RSA_PSS` | RSA private key | ≥ 2048 bits at generation (same rules as `RSA_OAEP`); SHA-512, MGF1-SHA-512, 64-byte salt |
| `DSA_DSS` | DSA private key | ≥ 2048 bits at generation; FIPS 186-3; signature = `r ‖ s`, fixed length |
| `ECC_DSS` | ECDSA private key | **NIST prime curves only**: P-192, P-224, P-256, P-384, P-521 (P-521 by default); Curve25519/Ed25519/Ed448 keys are rejected for DSS; signature = `r ‖ s`, fixed length |
| `ML_DSA_65` | ML-DSA private key | parameter set **exactly ML-DSA-65** (FIPS 204), ML-DSA-44/87 rejected; context `b"wacryptolib-payload-signature-v1"` |

Other parameters:

- The message sent to a trustee for signing MUST be a digest: trustees reject messages longer
  than 128 bytes (`MAX_PAYLOAD_LENGTH_FOR_SIGNATURE`).
- `signature_timestamp_utc` is an integer number of seconds.
- Digests (`payload_digest_value`) are 32 bytes (SHA256, SHA3_256) or 64 bytes (SHA512,
  SHA3_512); wacryptolib asserts a length between 32 and 64 bytes.

#### Shared secrets

- `key_shared_secret_shards` MUST hold 1 to 30 shards, and `1 ≤ key_shared_secret_threshold ≤ len(key_shared_secret_shards)`.
- Shamir operates on 16-byte chunks; each shard's byte length equals the PKCS#7-padded
  secret length (a multiple of 16, at least 16).
- Shard indices are the integers 1..n, all distinct; readers reject indices outside 1..30 and duplicates (§3.7).

---

## 12. Interoperability testing

The reference decryptor is wacryptolib's CPython implementation. A reimplementation SHOULD be
validated by:

1. producing cryptainers with known trustee keypairs (e.g. a `local_keyfactory` or imported
   `authenticator` keystore whose private keys are available on the test machine);
2. loading them with `wacryptolib.cryptainer.load_cryptainer_from_filesystem()` and checking
   them with `check_cryptainer_sanity()`;
3. decrypting them with `wacryptolib.cryptainer.decrypt_payload_from_cryptainer(cryptainer, keystore_pool=...)`
   (or the `flightbox` CLI), and checking that the payload matches and that the operation report
   has no integrity error;
4. covering: each payload algo, multiple payload layers, each asymmetric algo, nested
   symmetric layers, shared secrets (including threshold 1 and threshold = shard count,
   nested shared secrets), metadata null/non-null, empty payload, payload lengths around
   multiples of 16, streaming with odd chunk sizes, and signatures under each policy.

Primitive-level vectors: RFC 9180 Appendix A.2 (ECIES_X25519), RFC 8439 (ChaCha20-Poly1305),
the EAX paper vectors (AES_EAX), and `tests/_crypto_test_vectors.py` /
`tests/test_crypto_backend_vectors.py` in this repository.

### 12.1 Vectors and corpus for reimplementations

The C reimplementation derives its expected outputs from wacryptolib with Python generators, which
any implementation can run or read (`ports/reimplementations/c-language/tests/unit/`):

| Generator | Expected outputs |
|---|---|
| `generate_primitive_vectors.py` | AES-256 CMAC and EAX (the EAX paper messages with AES-256 keys), symmetric cipherdicts, RSA-OAEP chunks with a fixed seed, HPKE seals for X25519 (given ephemeral key) and ML-KEM-768 (given encapsulation coins), Shamir shards with given coefficients |
| `generate_backend_conformance_vectors.py` | published vectors of the underlying primitives (SP 800-38A, RFC 8439, RFC 4231, RFC 7748...), an AES-CTR counter wrapping around 2^128 (§3.4), raw RSA values, a deterministic ML-KEM-768 encapsulation |
| `generate_writer_expected_outputs.py` | wacryptolib's `dump_to_json_bytes()` and `dump_to_cbor_bytes()` of symkeys, key structs, shards, cipherdicts and other sample trees (§2.1, §2.2) |
| `generate_device_profile_samples.py` | valid and invalid device profiles, each with its expected error category and error location |
| `generate_wacbor_specification_vectors.py` | the test vectors of section 10 of the WA-CBOR specification |

In `compatibility/` (see its `README.md`): symmetric and asymmetric cipherdict vectors per algo
(`cipherdicts/*/<ALGO>/`, `cipherdicts/2026_post_quantum/ML_KEM_768/`), which an encryptor can re-encrypt
byte for byte from their recorded symkey; cryptoconfs, valid and `invalid/`, in both formats; cryptainers
with WA-CBOR key ciphertexts (`cryptainers/2026_cbor_key_ciphertexts/`); and the keystore pools holding the
private keys needed to decrypt test outputs (e.g. `keystores/2026_cbor_key_ciphertexts/cbor_key_ciphertexts_pool/`,
`keystores/2026_post_quantum/pq_pool/`). The signature-free cryptoconfs having a root `keychain_uid` can
be exported as device profiles with `scripts/flightbox/export_device_profile.py`.

### 12.2 Cryptainer checklist

The C interop suites (`ports/reimplementations/c-language/tests/interop/`, also run against the Rust
and Go implementations) check each produced cryptainer as
follows; a new implementation SHOULD run the same checks, in both file formats it writes:

1. it loads with `load_cryptainer_from_filesystem()` (payload file included when offloaded) and passes
   `check_cryptainer_sanity()` in both Python and JSON-Schema modes (`jsonschema_mode=True`);
2. re-encoding the loaded tree with wacryptolib in the same format gives the same bytes (meaningful for
   `J` only if §2.1 is followed, which the MicroPython port does not do, see §10.1);
3. every `key_ciphertext` parses in the format of its `key_ciphertext_format` field
   (`check_key_ciphertext_formats()` of `tests/_compatibility_corpus.py`), and the cryptainer has the
   same tree shape as one created by wacryptolib from the same cryptoconf and `F`;
4. it decrypts to the original payload with no error in the operation report, also after
   `flightbox convert-format` to the other file format, and with any threshold subset of shard trustees
   (one trustee's keys withheld);
5. rejected inputs (§5.5) give the expected error category and leave no output file;
6. with several crypto libraries or backends, a deterministic RNG gives identical bytes (§6.8).

### 12.3 Flightbox file checklist

An implementation which writes flightbox files (§9.2) SHOULD also run the checks of section 11.4 of
`docs/specifications/flightbox_file_format.md`, which the C interop suites run on every build with WA-CBOR:

1. a deterministic RNG gives identical flightbox files across builds and implementations, for several chunk
   sizes, 1 and sizes which are not multiples of 16 included;
2. the tail equals the offloaded WA-CBOR cryptainer made under the same RNG, the chunks hold its payload file,
   and the numbers of random draws are equal;
3. wacryptolib's `load_cryptainer_from_filesystem()` loads the file as `FINISHED` with no finding in its
   `operation_report`, the head equals the tail with its late fields reset, and decryption gives the payload
   back;
4. the file cut at each item boundary before the tail, saved as `<name>.flightbox~`, loads as `STARTED` with
   no finding;
5. its command-line tool follows the output names and overwrite rules of section 3 of the command-line
   specification for `--format flightbox`.
