# Returning revelation responses as a cryptainer

Date: 2026-12-26. Status: exploration report, nothing built. Code was read only, in this repository,
witness-angel-server and witness-angel-suite.

Question: during a revelation, the way the gateway hands decrypted symkeys and shards back to the decryptor is
hand-made. Could the authenticator instead return this data in a single cryptainer, built with the flightbox
encryptor, aimed at one or several public keys owned by the requestor?

"Public keys owned by the caller" is read here as the requestor's keys, i.e. the revelation station or claimant: it
is the one calling `submit_revelation_request`, and the one which must decrypt the response.

Short answer: yes, it is feasible and worth doing, provided the authenticator builds the response cryptoconf from a
fixed template, instead of accepting a cryptoconf sent by the requestor (or the gateway). It fixes the lack of
algorithm agility, the lack of integrity of the response and the per-symkey cost, but not the main trust weakness of
the protocol, the substitution of the response key by the gateway.

## 1. Current protocol

1. **Claimant** (`witness-angel-suite/recorder/python-flet/waflet_recorder/claimant.py`,
   `create_revelation_requests()`): generates one RSA response keypair, shared by all the requests of a batch, and
   sends `revelation_response_public_key`, `revelation_response_keychain_uid` and `revelation_response_key_algo`
   with the list of `symkey_decryption_requests`.
2. **Authenticator** (`witness-angel-suite/commonlib/python-universal/src/wacommon/authenticator_services.py`,
   `build_symkey_decryption_results()`): for each request, decrypts the request data (the Extended JSON cipherdict of
   an asymmetric key layer) into the key struct bytes with its own private key, then re-encrypts them with
   `encrypt_bytestring(RSA_OAEP, response_public_key)` and sends the JSON cipherdict as
   `symkey_decryption_response_data`. `check_revelation_request_acceptable()` refuses any algorithm other than
   RSA_OAEP.
3. **Gateway** (`witness-angel-server/src/waserver/apps/wagateway/core.py`, `accept_revelation_request()`):
   stores N opaque blobs on the `SymkeyDecryptionRequest` rows, after checking that the received request data match
   the expected ones and that each status is consistent with the presence of response data ("all or nothing"
   block).
4. **Decryptor** (`src/wacryptolib/cryptainer/_decryptor.py`,
   `_unwrap_predecrypted_symkeys()`): parses each cipherdict, decrypts it with the local response private key, and
   builds `predecrypted_symkey_mapper[request_data] -> [key_struct_bytes]`, later consumed by
   `_iter_predecrypted_symkeys()`, which checks the metadata of each key struct against the cryptainer.

Weaknesses:

- **One key, one algorithm**: RSA_OAEP only in practice; no ECIES_X25519, no hybrid post-quantum layer
  (ML_KEM_768), no way to require several response keys (e.g. several officers).
- **No integrity of the response** itself: anyone knowing the response public key (which the gateway stores) can
  forge a response; it is only caught later, when the key struct metadata or the payload integrity checks fail.
- **N asymmetric operations**: one RSA encryption per symkey or shard for the authenticator, and above all one RSA
  private operation per symkey or shard for the decryptor (costly with pure-Python or MicroPython backends, and for
  revelations covering many cryptainers).
- **Hand-written cryptographic glue** on both sides, outside the audited and cross-language cryptainer code.

## 2. Proposed design

### 2.1 Request

Replace the single response key by a list, and give the requestor's keys a keystore identity:

```
revelation_response_keystore_uid: UUID
revelation_response_public_keys: [{keychain_uid, key_algo, key_value}, ...]
```

The requestor's keys then form an ordinary `authenticator` trustee,
`{"trustee_type": "authenticator", "keystore_uid": <revelation_response_keystore_uid>}`, which the existing
encryptor and decryptor already know how to resolve (`get_trustee_proxy()` in
`src/wacryptolib/cryptainer/_base.py`, through `keystore_pool.get_foreign_keystore()`).

### 2.2 Authenticator

The authenticator builds the cryptoconf itself, from a fixed template, parameterized only by the response keys:

- payload cipher: an authenticated one, AES_EAX or CHACHA20_POLY1305;
- key cipher layers: the response keys applied as a chain (for example ECIES_X25519 then ML_KEM_768, for a hybrid
  post-quantum response); an optional shared-secret mode could allow "k of n" response keys;
- trustee: the requestor's `authenticator` trustee of section 2.1.

It registers the requestor's public keys in an `InMemoryKeystorePool` as a foreign keystore, and encrypts with the
flightbox core (`src/wacryptolib/cryptainer/_flightbox.py`).

The response is an ordinary in-memory WA-CBOR cryptainer with an inline payload, not a `.flightbox` file: the
append-only flightbox file format exists for streamed recordings, which a response does not need.

Why a template rather than a cryptoconf received from the requestor: the request transits through the gateway, and
an arbitrary cryptoconf could contain a `jsonrpc_api` trustee (the authenticator would then connect to an arbitrary
URL) or a `local_keyfactory` trustee (which would resolve to the authenticator's own keys).

Payload: one document per revelation request, for example:

```
{
    "revelation_request_uid": UUID,
    "symkey_decryption_results": [
        {"symkey_decryption_request_data": bytes, "symkey_decryption_status": str, "key_struct_bytes": bytes},
        ...
    ]
}
```

The key struct bytes are kept byte for byte, so that `_iter_predecrypted_symkeys()` and its metadata checks are
reused unchanged. Putting the `revelation_request_uid` in the cryptainer metadata ties the response to its request.

Portability: the flightbox encryptor exists in C, Rust, Go, MicroPython and in the TypeScript, Java and Swift
bindings, so a native mobile authenticator could produce responses without wacryptolib. This is probably the main
gain. Limits: ML_KEM_768 is CPython-only for now according to the flightbox encryptor specification, and the ports
are encryptor-only, so the authenticator still needs its own decryption of the requests (RSA_OAEP with its private
keys), which this proposal does not change.

### 2.3 Gateway

- `RevelationRequest`: add `revelation_response_keystore_uid`, the list of response public keys (a JSON field or a
  child model), and `revelation_response_cryptainer` (an encrypted `BinaryField`, empty until acceptance). This needs
  a migration.
- `SymkeyDecryptionRequest`: keeps only its status, still useful for the UIs ("3 of 5 decrypted");
  `symkey_decryption_response_data` and the "all or nothing" consistency block of `accept_revelation_request()` are
  no longer needed by the new format.
- `accept_revelation_request()`: takes the cryptainer, checks it with `ensure_validated_cryptainer`, enforces a size
  limit, and checks that its key layers target exactly the declared response keys (trustee, keychain uid, key algo),
  which catches buggy authenticators cheaply. Statuses are still received per request data, without response data.
- `RevelationRequestSerializer`: exposes the new fields to `list_requestor_revelation_requests()`.

### 2.4 Decryptor

`_unwrap_predecrypted_symkeys()` decrypts each response cryptainer with the standard `decrypt_payload()`, with
`gateway_urls=None` so that it cannot recurse into another revelation, parses the payload, checks the
`revelation_request_uid`, and fills the same `predecrypted_symkey_mapper`. That is one asymmetric operation per key
layer and per revelation request, instead of one per symkey or shard. The response private keys must be reachable as
the foreign keystore `revelation_response_keystore_uid` of the decryptor's keystore pool (today they are stored in
the local keyfactory of the claimant).

## 3. What it does not fix

**Substitution of the response key by the gateway.** The gateway relays the requestor's public keys, so it can hand
its own keys to the authenticator, decrypt every response, and re-encrypt them to the real keys. This is true today,
and a cryptainer does not change it. Fixing it requires the response keys to be authenticated out of band, for
example a fingerprint shown in both UIs, or a requestor signature checked against a key pinned by the authenticator.
That is a separate change.

**Authenticity in the other direction** becomes easy, though: the authenticator could sign the payload digest
(`payload_signatures` of the cryptainer), so that the decryptor knows the response comes from the real
authenticator. But the authenticator would need to publish a signing key, since its current keys are RSA_OAEP only.

## 4. Costs and risks

- **Compatibility**: the kivy and flet authenticators and the deployed decryptors use the current protocol. The
  gateway would carry both formats for a while, the presence of the new fields (or an explicit
  `revelation_response_format` field) selecting the format; the decryptor would read both.
- **Scope**: three repositories change: the gateway (witness-angel-server), this one (decryptor, and probably a
  `build_revelation_response_cryptainer()` helper shared by all authenticators, so that the template lives in one
  place), and the authenticators.
- **Gateway validation** becomes structural (is this a valid cryptainer, aimed at the declared keys?). The gateway
  can no longer check the content per item, but it cannot really check it today either, since the data are
  encrypted.
- **Validation burden on the authenticator**: it must check the response keys it receives (algorithms in an allowed
  list, key sizes) before building the cryptainer, as it checks the response key algorithm today.

## 5. Side finding, worth fixing either way

The gateway schemas validate `revelation_response_key_algo` and the `key_algo` fields with `SUPPORTED_CIPHER_ALGOS`
(`witness-angel-server/src/waserver/apps/wagateway/core.py`, `REVELATION_REQUEST_INPUT_PARAMETERS_SCHEMA` and
`PUBLIC_AUTHENTICATOR_SCHEMA`). That list includes the symmetric algorithms (AES_CBC, AES_EAX,
CHACHA20_POLY1305), so for example a revelation request with `revelation_response_key_algo="AES_CBC"`, or a
published authenticator key with `key_algo="AES_EAX"`, is accepted. These fields should be validated with
`SUPPORTED_ASYMMETRIC_CIPHER_ALGOS`.

## 6. Possible next steps

1. Fix the algorithm validation of section 5 in the gateway (independent, small).
2. Write an OpenSpec change in this repository for the response cryptainer format, the template and the
   decryptor side, with the gateway migration and the compatibility plan.
3. Decide separately how to authenticate the response keys (section 3).
