# Returning revelation responses as a cryptainer

Date: 2026-12-26, amended 2026-12-27 with section 3 (requester trustees from a whitelisted registry). Status:
exploration report, nothing built. Code was read only, in this repository, witness-angel-server and
witness-angel-suite.

Question: during a revelation, the way the gateway hands decrypted symkeys and shards back to the decryptor is
hand-made. Could the authenticator instead return this data in a single cryptainer, built with the flightbox
encryptor, aimed at one or several public keys owned by the requestor?

"Public keys owned by the caller" is read here as the requestor's keys, i.e. the revelation station or claimant: it
is the one calling `submit_revelation_request`, and the one which must decrypt the response.

Short answer: yes, it is feasible and worth doing, provided the authenticator builds the response cryptoconf from a
fixed template, instead of accepting a cryptoconf sent by the requestor (or the gateway). It fixes the lack of
algorithm agility, the lack of integrity of the response and the per-symkey cost. On its own it does not fix the
main trust weakness of the protocol, the substitution of the response key by the gateway; section 3 fixes it by
making the requester designate a requester trustee of a whitelisted public registry, whose public keys the key
guardian's authenticator gets from that registry and never from the gateway.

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

This first version still lets the gateway relay the public keys, and thus swap them. Section 3 replaces the key list
by the designation of a registered requester trustee: the request then only carries its identifier, plus at most an
ephemeral public key of the requester (section 3.6).

### 2.2 Authenticator

The authenticator builds the cryptoconf itself, from a fixed template, parameterized only by the response keys:

- payload cipher: an authenticated one, AES_EAX or CHACHA20_POLY1305;
- key cipher layers: the response keys applied as a chain (for example ECIES_X25519 then ML_KEM_768, for a hybrid
  post-quantum response); an optional shared-secret mode could allow "k of n" response keys;
- trustee: the requestor's `authenticator` trustee of section 2.1, i.e. the requester trustee of section 3.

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

- `RevelationRequest`: add `revelation_response_keystore_uid` (the requester trustee of section 3), at most one
  ephemeral response public key (section 3.6), and `revelation_response_cryptainer` (an encrypted `BinaryField`,
  empty until acceptance). This needs a migration.
- `SymkeyDecryptionRequest`: keeps only its status, still useful for the UIs ("3 of 5 decrypted");
  `symkey_decryption_response_data` and the "all or nothing" consistency block of `accept_revelation_request()` are
  no longer needed by the new format.
- `accept_revelation_request()`: takes the cryptainer, checks it with `ensure_validated_cryptainer`, enforces a size
  limit, and checks that its trustee is the designated requester trustee, which catches buggy authenticators
  cheaply (a convenience only: the gateway is not trusted for this check). Statuses are still received per request
  data, without response data.
- `RevelationRequestSerializer`: exposes the new fields to `list_requestor_revelation_requests()`.

### 2.4 Decryptor

`_unwrap_predecrypted_symkeys()` decrypts each response cryptainer with the standard `decrypt_payload()`, with
`gateway_urls=None` so that it cannot recurse into another revelation, parses the payload, checks the
`revelation_request_uid`, and fills the same `predecrypted_symkey_mapper`. That is one asymmetric operation per key
layer and per revelation request, instead of one per symkey or shard. The private keys of the requester trustee
must be reachable as the foreign keystore `revelation_response_keystore_uid` of the decryptor's keystore pool,
imported with its private keys and unlocked with its passphrase (today the ephemeral response keys are stored in the
local keyfactory of the claimant).

## 3. Fixing the substitution of the response keys by the gateway

### 3.1 The threat

The gateway relays the requestor's public keys, so it can hand its own keys to the authenticator, decrypt every
response, and re-encrypt them to the real keys, without the requester or the key guardian noticing. This is true
today, and a response cryptainer does not change it as long as its keys come through the gateway.

### 3.2 Proposal

- The requester designates, in its revelation request, a **requester trustee** taken from a **whitelisted public
  registry**, identified for humans by an email address. The request carries the identifier of this trustee, and no
  public key of its own (except the optional ephemeral layer of section 3.6).
- The key guardian's authenticator, once it has decrypted its symkeys or shards, builds the response cryptainer
  (section 2.2) aimed at **public keys of this requester trustee, as published in the registry**. It never uses
  public keys received in the request.
- So the gateway can no longer swap public keys, and the key guardian decides by themselves who the response
  cryptainer is aimed at: the authenticator shows the identity of the requester trustee, and the key guardian accepts
  or rejects on that basis.

A requester trustee is an ordinary keystore, for example one created with the authenticator software by the
requesting person or organization, whose public keys are published in the registry. The response cryptainer's
trustee is `{"trustee_type": "authenticator", "keystore_uid": <requester trustee uid>}`, and the revelation station
imports this keystore with its private keys to decrypt (section 2.4).

### 3.3 Condition: the registry must not depend on the gateway

The fix only holds if the authenticator can verify the registry without trusting the gateway: a registry served by
the gateway, unsigned, fixes nothing, since the gateway would just swap the keys in it. Options, which can be
combined:

1. **Signed registry (recommended)**: the registry is a document listing the requester trustees, signed by a
   registry authority whose public key is pinned in the authenticator (shipped with the software, or set by the key
   guardian at setup). It can then be distributed by any channel, the gateway included, since the gateway cannot
   forge the signature. The registry authority must not be the gateway operator, or the separation is void.
2. **Local whitelist of the key guardian**: the key guardian imports requester trustees out of band (file, QR code,
   fingerprint read aloud on the phone), and the authenticator only accepts these. Strongest and simplest, but manual,
   and it does not scale to many key guardians.
3. **Registry hosted by another operator, over HTTPS**: weakest, since trust then rests on TLS and on that operator;
   acceptable only as a transport for option 1.

Each entry of the registry could hold: the requester trustee uid (its keystore uid), the owner's name and
organization, the email address, the public keys (keychain uid, key algo, key value) and their fingerprints, a
validity period, and a status (active or revoked). The registry as a whole holds a version number and an expiry
date, and the authenticator refuses a version older than the last one it has seen, so that the gateway cannot serve
a stale registry in which a revoked trustee is still active.

### 3.4 The email address as identifier

The email address is a good human-facing identifier and lookup key, but it is not a security binding by itself: the
binding between the address and the keys is the registry authority's signature, given after the authority has
checked the address (and, ideally, the person or organization behind it) at enrollment. Rules worth fixing:

- one active entry per address, the address being normalized (lowercase, no Unicode confusables) before comparison;
- the address of a revoked entry is not silently reused for new keys: a key change is shown as such to key guardians;
- the registry is public, so personal addresses of requesters (lawyers, officers...) become public: functional
  addresses of organizations (for example `revelations@lawfirm.example`) are preferable.

The stable identifier used in protocol messages and cryptainers stays the trustee uid; the email address is what the
key guardian reads.

### 3.5 What the key guardian sees and decides

Before accepting, the authenticator shows the requester trustee's name, organization, email address and key
fingerprints, as verified in the registry, next to the request description. The key guardian accepts or rejects.
The authenticator could also let them aim the response at another trustee of their local whitelist (for example the
requester's lawyer rather than the requester), and it can remember the trustees it has already answered, warning
when the keys of a known trustee have changed.

The gateway can still change which trustee a request designates, but only to another whitelisted trustee, and the
key guardian sees it; the separation of section 3.3 is what keeps the gateway from getting a whitelisted entry for
itself.

### 3.6 Remaining risks and mitigations

- **Long-term keys instead of ephemeral ones**: today each batch of requests has its own response keypair; with
  registry keys, a later compromise of the requester trustee's private keys exposes every past response that was
  kept. Mitigations: chain, in the response cryptainer, one more key layer with an ephemeral public key generated by
  the requester for the batch (relayed by the gateway, but swapping it alone gains nothing, since the registry key
  layer remains); and delete response cryptainers from the gateway once retrieved, or after a retention period. The
  ephemeral layer protects against a later compromise of the trustee keys by someone other than the gateway,
  provided the requester deletes the ephemeral private key after decryption.
- **Compromise of the registry authority's key**: an attacker could whitelist its own trustee. Mitigations: keep this
  key offline, give each registry version a short validity, and rely on the authenticator's memory of known trustees
  (section 3.5).
- **Revocation**: a compromised requester trustee is revoked in the next registry version; the anti-rollback rule of
  section 3.3 makes the revocation effective once authenticators have fetched that version.
- **Denial of service**: the gateway can still drop requests or responses, as today; this proposal does not address
  availability.
- **Compromise of the revelation station**: out of scope, since it legitimately receives the symkeys.

### 3.7 Consequences on the components

- **Gateway**: `submit_revelation_request()` takes the requester trustee uid (and the optional ephemeral public key)
  instead of the response public key. The gateway may host a copy of the signed registry for convenience (for example
  a `get_requester_trustee_registry()` JSON-RPC method returning the signed document as is), but it is not its
  authority.
- **Authenticator**: fetches and verifies the registry, keeps the last version seen and the known trustees, shows the
  trustee identity, and takes the response keys from the registry only.
- **Requester and revelation station**: enroll their requester trustee in the registry once, then import its
  keystore, with its private keys, on the revelation station.
- **Registry authority**: a new role, with its own enrollment procedure (email check, identity check) and signing
  key; who runs it is an organizational choice as much as a technical one.

## 4. Authenticity in the other direction

The response cryptainer also makes the reverse authentication easy: the authenticator could sign the payload digest
(`payload_signatures` of the cryptainer), so that the decryptor knows the response comes from the real
authenticator. But the authenticator would need to publish a signing key, since its current keys are RSA_OAEP only.

## 5. Costs and risks

- **Compatibility**: the kivy and flet authenticators and the deployed decryptors use the current protocol. The
  gateway would carry both formats for a while, the presence of the new fields (or an explicit
  `revelation_response_format` field) selecting the format; the decryptor would read both.
- **Scope**: three repositories change: the gateway (witness-angel-server), this one (decryptor, and probably a
  `build_revelation_response_cryptainer()` helper shared by all authenticators, so that the template lives in one
  place), and the authenticators.
- **Gateway validation** becomes structural (is this a valid cryptainer, aimed at the declared keys?). The gateway
  can no longer check the content per item, but it cannot really check it today either, since the data are
  encrypted.
- **Validation burden on the authenticator**: it must check the registry signature and version, and the response
  keys it takes from the registry (algorithms in an allowed list, key sizes), before building the cryptainer, as it
  checks the response key algorithm today.
- **Registry**: a new piece of infrastructure and a new role (section 3.7), in which requesters must enroll before
  their first revelation.

## 6. Side finding, worth fixing either way

The gateway schemas validate `revelation_response_key_algo` and the `key_algo` fields with `SUPPORTED_CIPHER_ALGOS`
(`witness-angel-server/src/waserver/apps/wagateway/core.py`, `REVELATION_REQUEST_INPUT_PARAMETERS_SCHEMA` and
`PUBLIC_AUTHENTICATOR_SCHEMA`). That list includes the symmetric algorithms (AES_CBC, AES_EAX,
CHACHA20_POLY1305), so for example a revelation request with `revelation_response_key_algo="AES_CBC"`, or a
published authenticator key with `key_algo="AES_EAX"`, is accepted. These fields should be validated with
`SUPPORTED_ASYMMETRIC_CIPHER_ALGOS`.

## 7. Possible next steps

1. Fix the algorithm validation of section 6 in the gateway (independent, small).
2. Write an OpenSpec change in this repository for the response cryptainer format, the template and the
   decryptor side, with the gateway migration and the compatibility plan.
3. Decide who runs the registry authority of section 3, and which registry options (signed registry, local
   whitelist) the authenticators support; then specify the registry document format, its signature and its
   anti-rollback rule, in the same OpenSpec change or in a separate one.
