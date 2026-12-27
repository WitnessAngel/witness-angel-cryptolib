# Returning revelation responses as a cryptainer

Date: 2026-12-26, amended 2026-12-27 with the requester trustees of a whitelisted registry (section 4, numbered 3
at the time), and amended again on 2026-12-27 with a security review: threat model (section 2), signed requests and
responses bound to each other (sections 3 and 5), signature, freshness, revocation and rotation of the registry
(section 4.4), and the list of the weaknesses found (section 8). Status: exploration report, nothing built. Code
was read only, in this repository, witness-angel-server and witness-angel-suite; `file:line` references are those
of their working trees on 2026-12-27.

## Open questions for the project owner

These need a decision before the design is built (details in section 9):

1. Who runs the registry authority? It should be independent of the gateway operator, ideally of the software
   publisher too. One authority, or several that must agree (k of n)?
2. How long is each registry version valid? Seven days is suggested, but an expired registry stops every
   revelation.
3. Should registry entries checked only by email ("mailbox only") be accepted at all?
4. May new authenticators still answer requests in the current format, and until when?
5. Is it acceptable to trust the key guardian's signature key the first time it is fetched from the gateway? And is
   a proof of release that can be shown to third parties wanted?
6. Is the out-of-band verification code optional, or required for a first request?
7. Should requests be encrypted to the key guardian now, or later?
8. How exactly are key fingerprints computed, and what are the numeric limits (sizes, counts)?

Question: during a revelation, the way the gateway hands decrypted symkeys and shards back to the decryptor is
hand-made. Could the authenticator instead return this data in a single cryptainer, built with the flightbox
encryptor, aimed at one or several public keys owned by the requester?

"Public keys owned by the caller" is read here as the requester's keys, i.e. the revelation station or claimant: it
is the one calling `submit_revelation_request`, and the one which must decrypt the response.

Short answer: yes, it is feasible and worth doing, under three conditions:

- the authenticator builds the response cryptoconf from a fixed template, instead of accepting a cryptoconf sent by
  the requester (or the gateway), and the decryptor refuses a response cryptainer of any other shape (sections 3.2
  and 3.4);
- the response keys are those of a requester trustee of a whitelisted, signed public registry, which the key
  guardian's authenticator verifies without trusting the gateway (section 4);
- the request is signed by this requester trustee and the response by the key guardian, each signature covering
  the whole message, and the response names the request it answers (section 5).

The response cryptainer fixes the lack of algorithm agility, the lack of integrity of the response and the
per-symkey cost. On its own it does not fix the main trust weakness of the protocol, the substitution of the
response key by the gateway; the registry of section 4 fixes it. The security review found that the registry is not
enough either: without signed requests, the gateway can still rewrite what the key guardian reads, or strip the new
fields so that the authenticator answers with the current protocol. Section 8 lists the weaknesses found, their
severity, and what remains an accepted risk.

## 1. Current protocol

1. **Claimant** (`witness-angel-suite/recorder/python-flet/waflet_recorder/claimant.py:48`,
   `create_revelation_requests()`): generates one RSA response keypair, shared by all the requests of a batch, and
   sends `revelation_response_public_key`, `revelation_response_keychain_uid` and `revelation_response_key_algo`
   with the list of `symkey_decryption_requests`.
2. **Authenticator** (`witness-angel-suite/commonlib/python-universal/src/wacommon/authenticator_services.py:328`,
   `build_symkey_decryption_results()`): for each request, decrypts the request data (the Extended JSON cipherdict of
   an asymmetric key layer) into the key struct bytes with its own private key, then re-encrypts them with
   `encrypt_bytestring(RSA_OAEP, response_public_key)` and sends the JSON cipherdict as
   `symkey_decryption_response_data`. `check_revelation_request_acceptable()` (line 316) refuses any algorithm
   other than RSA_OAEP.
3. **Gateway** (`witness-angel-server/src/waserver/apps/wagateway/core.py:240`, `accept_revelation_request()`):
   stores N opaque blobs on the `SymkeyDecryptionRequest` rows, after checking that the received request data match
   the expected ones and that each status is consistent with the presence of response data ("all or nothing"
   block, lines 304-323).
4. **Decryptor** (`src/wacryptolib/cryptainer/_decryptor.py:352`, `_unwrap_predecrypted_symkeys()`): parses each
   cipherdict, decrypts it with the local response private key, and builds
   `predecrypted_symkey_mapper[request_data] -> [key_struct_bytes]`, later consumed by
   `_iter_predecrypted_symkeys()` (line 1189), which checks the metadata of each key struct against the cryptainer.

Weaknesses:

- **One key, one algorithm**: RSA_OAEP only in practice; no ECIES_X25519, no hybrid post-quantum layer
  (ML_KEM_768), no way to require several response keys (e.g. several officers).
- **No integrity of the response** itself: anyone knowing the response public key (which the gateway stores) can
  forge a response; it is only caught later, when the key struct metadata or the payload integrity checks fail.
- **N asymmetric operations**: one RSA encryption per symkey or shard for the authenticator, and above all one RSA
  private operation per symkey or shard for the decryptor (costly with pure-Python or MicroPython backends, and for
  revelations covering many cryptainers).
- **Hand-written cryptographic glue** on both sides, outside the audited and cross-language cryptainer code.

Found in the same code during the security review, and relevant to any new design:

- **Nothing is authenticated end to end**: `submit_revelation_request()` takes no credential (`core.py:113`), so
  anyone can send a request to any published authenticator, under any `revelation_requestor_uid`. The gateway
  assigns the `revelation_request_uid` itself (`models.py:91`), and can alter the description, the response key and
  the list of symkeys before the key guardian reads them.
- **The key guardian approves blindly**: both authenticators show the description, the cryptainer names and the
  cryptainer metadata as the gateway sends them, then decrypt whatever cipherdict each request holds, without
  comparing the metadata of the decrypted key struct with the ones displayed (`authenticator_services.py:345-352`;
  "FIXME handle cases of corruption or metadata mismatch" in the kivy screen,
  `commonlib/python-kivy/src/wakivy/screens/authenticator_revelation_request_detail.py:222`), although
  `check_key_struct_metadata()` exists for this (`src/wacryptolib/trustee.py:72`). The `METADATA_MISMATCH` status of
  the gateway is never produced.
- **The requestor uid is a password which the gateway hands out**: `list_requestor_revelation_requests()` only
  asks for the `revelation_requestor_uid` (`core.py:180`), and this uid is among the fields that authenticators
  receive (`serializers.py:114`). A key guardian who got one request can thus list every request of that requester,
  to every key guardian, with descriptions, cryptainer names and response blobs.
- **The response key is not ephemeral in practice**: it is stored without passphrase in the local keyfactory of the
  claimant (`claimant.py:62-64`, `src/wacryptolib/keystore.py:842`) and only deleted when no request could be
  submitted (`claimant.py:86-88`). The decryptor needs it at every decryption, since it reads the responses from
  the gateway each time (`_decryptor.py:607-617`), under the keychain uid and the algorithm that the gateway returns
  (`_decryptor.py:360-361`).

## 2. Threat model and security goals

### 2.1 Parties, and what each one is trusted for

- **Key guardian and authenticator**: trusted to keep their private keys and to decide. The authenticator software
  is trusted to show the request faithfully. A key guardian is not trusted for availability (they may never answer).
- **Requester and requester trustee**: the requester runs a revelation station, which holds the cryptainers and the
  keystore of a requester trustee (section 4.2), with its private keys. It is trusted with the key material it is
  given, and with nothing else: the protocol proves who signed a request, not that its justification is true.
- **Registry authority**: trusted to bind an identity (name, organization, email address) to public keys, and to
  revoke entries in time. It never sees a request, a response or a private key of anyone else.
- **Gateway**: trusted for availability only. It is not trusted for confidentiality, integrity, freshness or
  ordering of anything it relays or stores, nor for the public keys it serves.
- **Software publisher**: trusted for the integrity of the applications and of the keys pinned in them. No protocol
  protects against a publisher shipping altered software; if the publisher also runs the gateway, "untrusted
  gateway" then means a compromised server or administrator, not the organization as a whole.
- **Network**: untrusted. TLS to the gateway only protects against third parties; nothing below relies on it.

### 2.2 Attackers considered

- **Malicious or compromised gateway**: reads and rewrites every stored or relayed field, forges requests,
  responses, acceptances and rejections (it sees every `keystore_secret` in transit, `core.py:34`), replays,
  reorders, withholds, mixes messages of different requests, serves stale documents, and strips fields to force an
  older protocol.
- **Malicious requester**, registered or not: asks for more than its justification covers, mislabels the cryptainers
  of a request, sends crafted request data, names someone else's trustee.
- **Compromised registry authority** (signing key stolen, or dishonest staff): adds an entry for itself, or swaps the
  keys of an existing entry.
- **Thief of an authenticator device**, without the passphrase: reads the keystore files, the `keystore_secret`
  (stored in clear in the keystore metadata, `src/wacryptolib/authenticator.py:63`) and the local state.
- **Later compromise** of the long-term private keys of a requester trustee, by someone holding old responses.
- **Colluding parties**: gateway with a registered trustee; gateway with the registry authority.

### 2.3 Security goals

- **G1, confidentiality**: the revealed key structs can only be read by the requester trustee whose verified
  identity the key guardian saw and accepted.
- **G2, informed consent**: what the key guardian reads (who asks, why, for which keys, until when) is what the
  requester trustee signed; nobody in between can change it.
- **G3, response integrity**: the decryptor only uses key material from a response made for its own request, by the
  key guardian it asked; no replay, reordering or mixing between requests, requesters or key guardians.
- **G4, no downgrade**: neither the gateway nor a stale document can make a party use weaker algorithms, fewer key
  layers or the current protocol without that party knowing.
- **G5, limited damage of a later key compromise**: responses kept by the gateway or recorded on the network stay
  unreadable when the long-term keys of the requester trustee leak afterwards.
- **G6, registry freshness**: a revoked requester trustee stops being accepted within a bounded, known delay.

### 2.4 Out of scope

- Availability: the gateway can drop or delay anything, as today.
- A compromised revelation station or requester trustee: it legitimately receives the symkeys.
- A stolen authenticator whose passphrase is known, and a key guardian who cooperates with an attacker.
- The authenticity of the key guardians' public keys used at recording time. Recorders can import them from the
  gateway (`recorder/python-flet/waflet_recorder/guardians.py:152`), which can therefore substitute them before
  any recording is made: the same attack as the one of section 4.1, in the other direction. It needs its own
  study; section 5.3 depends on it for the key guardians' signature keys.

## 3. Proposed design

### 3.1 Request

The requester no longer sends a response public key. A first version of this proposal sent a list of keys
(`revelation_response_public_keys`) with a keystore uid, but the gateway relays them and can swap them, like the
single key of today. The request now designates a registered requester trustee (section 4), and is signed by it:

```
revelation_request_body: bytes         # the WA-CBOR document below, serialized once by the requester
revelation_request_signatures: [{keychain_uid, signature_algo, signature_struct}, ...]
```

```
{
    "revelation_request_format": "revelation_request_2.0",
    "revelation_request_nonce": bytes,                 # 32 random bytes
    "revelation_request_creation_datetime": datetime,
    "revelation_request_expiry_datetime": datetime,
    "authenticator_keystore_uid": UUID,                # the key guardian asked
    "requester_trustee": {
        "registry_uid": UUID,
        "keystore_uid": UUID,
        "response_public_keys": [{keychain_uid, key_algo, key_fingerprint}, ...]
    },
    "ephemeral_response_public_keys": [{keychain_uid, key_algo, key_value}, ...],
    "revelation_request_description": str,
    "symkey_decryption_requests": [
        {cryptainer_uid, cryptainer_name, cryptainer_metadata, keychain_uid, key_algo,
         symkey_decryption_request_data},
        ...
    ]
}
```

- **Signed bytes**: the gateway stores and relays `revelation_request_body` byte for byte. The signatures cover
  these bytes (section 5.1); the authenticator parses them after verifying the signatures, and uses no other copy
  of any field, whatever the gateway sends next to them.
- **Request digest**: `revelation_request_digest` is the 64-byte value which the signatures sign (section 5.1). It
  identifies the request for the requester, the authenticator and the response. The `revelation_request_uid`
  assigned by the gateway stays a transport handle, with no security meaning.
- **`requester_trustee.response_public_keys`**: the response keys of the trustee's registry entry, in the order of
  the entry, as the requester reads them. Both sides must see the same keys (section 3.2), so the algorithms of the
  response are part of the signed request. A fingerprint is a digest of a canonical encoding of the public key, for
  example SHA-256 of its DER `SubjectPublicKeyInfo`; this is to be specified, since wacryptolib has no fingerprint
  function and keys travel as PEM, whose bytes are not canonical.
- **`ephemeral_response_public_keys`**: one or two public keys generated for this request only (ECIES_X25519, and
  ML_KEM_768 for a post-quantum layer), see section 4.7. Being inside the signed body, the gateway cannot swap them.
- **Expiry**: at most a duration fixed by the specification after the creation date (for example 90 days).
- **Pending request record**: the requester keeps, for each request, the body bytes, the digest and the ephemeral
  private keys, the latter protected by the passphrase of the requester trustee keystore (which the requester
  types anyway, to sign). The decryptor relies on this record, not on what the gateway returns (section 3.4).
- **Limits**, enforced by the gateway and again by the authenticator: size of the body, number of symkey
  decryption requests, length of the description and of each cryptainer name, size of each cryptainer metadata.

### 3.2 Authenticator

**Before showing a request**, the authenticator checks, and treats a request failing any check as invalid (never
shown as a normal request, never answerable):

1. the body is within the limits and its format is `revelation_request_2.0`;
2. `authenticator_keystore_uid` is the uid of its own keystore;
3. its registry is valid and current (section 4.4), and holds an active entry for `requester_trustee.keystore_uid`,
   under the same `registry_uid`;
4. the signatures verify with the signature keys of that entry (section 5.2);
5. the creation date is not in the future, the expiry date is not passed (with a tolerance for clock skew), and the
   lifetime is within the maximum;
6. `response_public_keys` equal the response keys of the registry entry (same keychain uids, algorithms,
   fingerprints and order), and it implements every algorithm among them and among the ephemeral keys; it never
   skips a key layer it cannot produce;
7. there is at least one ephemeral public key, and each one is a well-formed ECIES_X25519 or ML_KEM_768 key
   (`check_asymmetric_encryption_key_sanity()`, `src/wacryptolib/cipher.py:283`);
8. the request digest is not in its list of requests already accepted or rejected (else it is shown as a replay).

**On acceptance**, for each symkey decryption request, the authenticator decrypts the request data with its private
key as today, then checks the key struct with `check_key_struct_metadata()` against the cryptainer metadata of the
signed request: a malformed key struct gives `CORRUPTED`, other metadata give `METADATA_MISMATCH`, and no key
material is returned in either case. The key guardian thus only releases key structs whose metadata are the ones
they were shown.

**Response payload**: one document per revelation request, signed by the authenticator (section 5.3):

```
{
    "revelation_response_body": bytes,     # the WA-CBOR document below, serialized once by the authenticator
    "revelation_response_signatures": [{keychain_uid, signature_algo, signature_struct}, ...]
}
```

```
{
    "revelation_response_format": "revelation_response_2.0",
    "revelation_request_digest": bytes,                # the request answered
    "revelation_response_nonce": bytes,                # 32 random bytes
    "revelation_response_creation_datetime": datetime,
    "revelation_response_decision": "ACCEPTED" | "REJECTED",
    "authenticator_keystore_uid": UUID,
    "requester_trustee_keystore_uid": UUID,
    "response_public_keys": [{keychain_uid, key_algo, key_fingerprint}, ...],   # every key layer used, in order
    "registry_version": int,                           # the registry version the authenticator relied on
    "symkey_decryption_results": [
        {"symkey_decryption_request_data": bytes, "symkey_decryption_status": str, "key_struct_bytes": bytes},
        ...
    ]
}
```

The key struct bytes are kept byte for byte, so that `_iter_predecrypted_symkeys()` and its metadata checks are
reused unchanged. A rejection can be sent the same way, with the decision `REJECTED` and no result, so that the
requester can tell a real rejection from one made up by the gateway.

**Response cryptainer**: the authenticator builds the cryptoconf itself, from a fixed template, whose only
parameters are the keys of the signed request and of the registry entry:

```
{
    "payload_cipher_layers": [{
        "payload_cipher_algo": "CHACHA20_POLY1305",
        "payload_ciphertext_signatures": [],
        "key_cipher_layers": [
            {"key_cipher_algo": ..., "keychain_uid": ..., "key_cipher_trustee": T},   # each ephemeral key, in order
            {"key_cipher_algo": ..., "keychain_uid": ..., "key_cipher_trustee": T}    # each registry key, in order
        ]
    }]
}
T = {"trustee_type": "authenticator", "keystore_uid": <requester trustee uid>}
cryptainer_metadata = {"revelation_request_digest": <request digest>}
```

- payload cipher: CHACHA20_POLY1305, an authenticated cipher which every flightbox port has (the MicroPython profile
  has no AES_EAX, `docs/flightbox_specifications/flightbox_encryptor_specification.md:1364`);
- key cipher layers: the ephemeral keys then the registry keys, applied as a chain, so that every private key is
  needed to decrypt (for example ECIES_X25519 then ML_KEM_768 registry keys, for a hybrid post-quantum response).
  A "k of n" shared-secret mode is left out: each variation of the template is a new format version, so that the
  decryptor accepts exactly one shape per version;
- cryptainer metadata: the request digest. The flightbox core copies the metadata into the key struct of every
  asymmetric layer (`src/wacryptolib/cryptainer/_flightbox.py:437`), which ties the key layers to the request;
- WA-CBOR, with an inline payload, not a `.flightbox` file: the append-only flightbox file format exists for
  streamed recordings, which a response does not need.

The authenticator resolves the template against a keystore pool holding only these public keys, under the
requester trustee uid, and encrypts with the flightbox core (`src/wacryptolib/cryptainer/_flightbox.py`).
`InMemoryKeystorePool` can only register a foreign keystore through a test helper today
(`src/wacryptolib/keystore.py:816`), so a small public API is needed.

Why a template rather than a cryptoconf received from the requester: an arbitrary cryptoconf could contain a
`jsonrpc_api` trustee (the authenticator would then connect to an arbitrary URL) or a `local_keyfactory` trustee
(which would resolve to the authenticator's own keys), see `get_trustee_proxy()`
(`src/wacryptolib/cryptainer/_base.py:239`).

Portability: the flightbox encryptor exists in C, Rust, Go, MicroPython and in the TypeScript, Java and Swift
bindings, so a native mobile authenticator could produce responses without wacryptolib. This is probably the main
gain. Limits:

- ML_KEM_768 is missing from the MicroPython profile only (specification, lines 1364-1365). The heading "CPython
  only for now" of the specification (line 471) is out of date: its C, Rust and Go profiles and the bindings have
  ML_KEM_768 (sections 10.2 to 10.5).
- The ports take a device profile (a cryptoconf with the raw public keys of its trustees), which the authenticator
  builds from the template.
- The ports are encryptor-only and reject signature confs (specification, lines 1417-1418 and 1450-1451). This is
  why the signature is inside the payload, and not a signature conf of the cryptainer (section 5.1). A native
  authenticator still needs, from its platform: the decryption of the requests (RSA_OAEP with its private keys, as
  today), the verification of the registry and request signatures, the creation of the response signature, and
  WA-CBOR.

### 3.3 Gateway

- `RevelationRequest`: add `revelation_request_body`, `revelation_request_signatures`, the request digest (unique,
  so that the same body cannot be submitted twice) and `revelation_response_cryptainer` (an encrypted
  `BinaryField`, empty until acceptance). This needs a migration. The gateway may copy fields of the body into
  columns for its own queries and admin pages; clients ignore these copies.
- `SymkeyDecryptionRequest`: keeps only its status, still useful for the UIs ("3 of 5 decrypted");
  `symkey_decryption_response_data` and the "all or nothing" consistency block of `accept_revelation_request()` are
  no longer needed by the new format. These statuses, and the `ACCEPTED` or `REJECTED` status of the request, are
  hints which the gateway can make up: the ones the decryptor relies on are inside the signed response.
- `submit_revelation_request()`: takes the signed request. The gateway checks the limits, and verifies the
  signatures against its copy of the registry, to drop requests that no authenticator would accept and to limit
  the rate per requester trustee. This is a filter against spam, not a security check: authenticators verify again.
- `accept_revelation_request()`: takes the cryptainer, checks it with `ensure_validated_cryptainer`
  (`src/wacryptolib/cryptainer/_validation.py:774`), enforces a size limit derived from the request (number of
  results, maximum key struct size), and checks that its shape is the template for the designated requester
  trustee, which catches buggy authenticators cheaply (a convenience only: the gateway is not trusted for this
  check). The gateway depends today on the `waserver_stable` branch of wacryptolib
  (`witness-angel-server/pyproject.toml:33`), which has neither this function, WA-CBOR, nor any asymmetric cipher
  other than RSA_OAEP: this dependency must move first.
- `list_requestor_revelation_requests()`: returns the signed request and the response cryptainer. Requesters
  authenticate with a requester secret, set at their first submission and stored hashed, as authenticators do
  with their keystore secret, and `revelation_requestor_uid` is no longer sent to authenticators (section 7).
- Retention: the gateway deletes a response cryptainer when the requester acknowledges it, or after a retention
  period, and expired requests likewise (section 4.7).
- What the gateway still learns: who asks which key guardian and when, the requester trustee, the description, the
  cryptainer names, uids and metadata, the number of keys and the size of the response. Encrypting the signed
  request for the key guardian's public keys, as a cryptainer too, would hide all but the first item from a gateway
  which only reads its database; it is left as a possible extension (section 9).

### 3.4 Decryptor

`_unwrap_predecrypted_symkeys()` no longer trusts the gateway for anything but delivering bytes. For each request
returned by the gateway, in this order:

1. **Find the pending request record** by the request digest, recomputed from the returned body bytes. A request
   without a local record is ignored. For a recorded request of format 2.0, a response in the current format is
   refused (section 5.5).
2. **Check the shape before any key operation**: enforce the size limit, run `ensure_validated_cryptainer`, then
   compare the cryptainer with the template rebuilt from the record: one payload layer, CHACHA20_POLY1305, no
   signature conf, the expected key cipher layers (algorithms, keychain uids, the requester trustee as only
   trustee), an inline ciphertext, the state `FINISHED`, and the expected `cryptainer_metadata`. Any difference
   refuses the response before a private key is unlocked or a host contacted. Without this check, a cryptainer
   supplied by the gateway could name a `jsonrpc_api` trustee, which the standard decryptor would contact, or the
   `local_keyfactory` (specification, lines 141-148).
3. **Decrypt** with the standard `decrypt_payload()`, with `gateway_urls=None` so that it cannot recurse into
   another revelation, and with a keystore pool holding only the keypairs of the requester trustee and the
   ephemeral keypairs of the record. Any `ERROR` entry of the operation report refuses the response, including
   `METADATA_INTEGRITY_ERROR`, which the standard decryptor reports while still returning the payload.
4. **Verify the signatures** of `revelation_response_body`, then parse it and check that it answers this request
   (sections 5.3 and 5.4).
5. **Fill** the same `predecrypted_symkey_mapper` with the `DECRYPTED` results whose request data belong to the
   recorded request; other results are refused and reported.
6. **Store and clean up**: re-encrypt the verified payload for the registry keys of the requester trustee alone,
   keep this copy locally for later decryptions, delete the ephemeral private keys, and ask the gateway to delete
   the response (section 4.7).

That is one asymmetric operation per key layer and per revelation request, instead of one per symkey or shard. The
private keys of the requester trustee must be reachable by the revelation station, imported with their passphrase
protection (`import_foreign_keystore_from_keystore_tree()`, `src/wacryptolib/keystore.py:921`) and unlocked with
the passphrase; today the response keys are stored unprotected in the local keyfactory of the claimant.

## 4. Fixing the substitution of the response keys by the gateway

### 4.1 The threat

The gateway relays the requester's public keys, so it can hand its own keys to the authenticator, decrypt every
response, and re-encrypt them to the real keys, without the requester or the key guardian noticing. This is true
today, and a response cryptainer does not change it as long as its keys come through the gateway.

### 4.2 Proposal

- The requester designates, in its revelation request, a **requester trustee** taken from a **whitelisted public
  registry**, identified for humans by an email address. The request carries the identifier of this trustee, the
  fingerprints of its registry keys, and no long-term public key of its own; its ephemeral public keys are covered
  by the request signature (sections 3.1 and 4.7).
- The key guardian's authenticator, once it has decrypted its symkeys or shards, builds the response cryptainer
  (section 3.2) aimed at **public keys of this requester trustee, as published in the registry**. It never uses
  long-term public keys received in the request.
- So the gateway can no longer swap public keys, and the key guardian decides by themselves who the response
  cryptainer is aimed at: the authenticator shows the identity of the requester trustee, and the key guardian accepts
  or rejects on that basis.

A requester trustee is an ordinary keystore, for example one created with the authenticator software by the
requesting person or organization, whose public keys are published in the registry: response keys (ECIES_X25519,
ML_KEM_768 or RSA_OAEP) and signature keys (ECC_DSS, RSA_PSS or ML_DSA_65), which a keystore can already hold
(`src/wacryptolib/keystore.py:72`). The response cryptainer's trustee is
`{"trustee_type": "authenticator", "keystore_uid": <requester trustee uid>}`, and the revelation station holds this
keystore with its private keys, to sign requests and to decrypt responses (section 3.4).

### 4.3 Condition: the registry must not depend on the gateway

The fix only holds if the authenticator can verify the registry without trusting the gateway: a registry served by
the gateway, unsigned, fixes nothing, since the gateway would just swap the keys in it. Options, which can be
combined:

1. **Signed registry (recommended)**: the registry is a document listing the requester trustees, signed by a
   registry authority whose public keys are pinned in the authenticator (section 4.4). It can then be distributed by
   any channel, the gateway included, since the gateway cannot forge the signature; it can only withhold new
   versions, which the expiry date of section 4.4 bounds.
2. **Local whitelist of the key guardian**: the key guardian imports requester trustees out of band (file, QR code,
   fingerprint read aloud on the phone), and the authenticator only accepts these. Strongest and simplest, but manual,
   and it does not scale to many key guardians. A trustee pinned this way takes precedence: if the registry later
   shows other keys for it, the authenticator refuses its requests until the key guardian pins the new keys.
3. **Registry hosted by another operator, over HTTPS**: weakest, since trust then rests on TLS and on that operator;
   acceptable only as a transport for option 1.

The registry authority must not be the gateway operator: another legal entity, with other administrators and
another hosting. If one organization runs both, the registry only protects against a compromise of the gateway
server, not against its operator; the same holds for the software publisher, who chooses the pinned keys
(section 2.1).

### 4.4 Registry document: signature, freshness, revocation, rotation

**Documents.** Two documents, each made of a body serialized once (WA-CBOR) and of signatures over these bytes
(section 5.1, each with its own domain separation tag):

- the **authority statement**, signed by the *root keys* of the registry authority: the `registry_uid`, a statement
  version, an expiry date (long, for example one year), and the public keys allowed to sign registry versions, the
  *registry signing keys*. Root keys stay offline and only sign statements;
- the **registry version**, signed by the registry signing keys: `registry_format`, `registry_uid`,
  `registry_version` (an integer, incremented by one), creation and expiry datetimes, the digest of the previous
  version, and the entries.

Each entry holds: the requester trustee uid (its keystore uid), the owner's name and organization, the email
address, how the identity was verified (section 4.5), the enrollment date, the signature public keys and the
response public keys (keychain uid, key algo, key value), the date of their last change, a validity period, and a
status (active or revoked, with the date and the reason of the revocation). Revoked entries stay in the registry,
so that neither their uid nor their email address is silently reused.

**Pinning.** The authenticator pins the `registry_uid` and the root public keys, shipped with the software; their
fingerprints are published by the authority out of band, so that a key guardian can compare them. A key guardian
may pin another authority at setup (for example the one of their organization). An authenticator may also require
the signatures of several independent authorities on the same registry (k of n), so that one compromised
authority is not enough.

**Acceptance rule.** The authenticator accepts a registry version only if:

1. the authority statement is signed by the pinned root keys, its version is not lower than the last one accepted,
   and it is not expired;
2. the registry version is signed by the registry signing keys of that statement, and holds the pinned
   `registry_uid`;
3. its `registry_version` is not lower than the last one accepted. A document with the same version number but
   another digest shows a compromised or faulty authority: the authenticator stops answering and warns. When the
   version directly follows the stored one, the digest of the previous version must match;
4. its creation date is not in the future and its expiry date is not passed (with a tolerance for clock skew).

The authenticator stores the last accepted statement and registry version, with their digests; this state belongs
to the authenticator export. A new or restored authenticator has no such memory: the software release embeds a
minimum version number, and rule 4 bounds the rest.

**Freshness.** Registry versions have a short validity (for example 7 days; a decision of section 9), re-issued
even when no entry changes. A gateway or a network attacker withholding new versions can thus keep a revoked
trustee accepted at most until the version held by the authenticator expires. Past this date, the authenticator
answers no request until it gets a valid version: it fails closed. It fetches the registry from at least two
sources (the authority's own site, the copy of the gateway) and keeps the highest valid version.

**Revocation.** A compromised or withdrawn requester trustee is marked revoked in the next registry version. Every
request of a revoked entry is refused, whatever its creation date. The revocation is effective for an authenticator
once it has accepted that version, so at the latest one validity period later. Responses already sent cannot be
recalled: section 4.7 limits what they expose.

**Rotation.**

- *Keys of a requester trustee*: the entry keeps its uid and gets new keys, under new keychain uids. The registry
  can carry a signature of the new key list by the previous signature key, which the authenticator shows as "key
  change endorsed by the previous keys" or not (a lost or compromised key cannot endorse). Requests signed before
  the change no longer match the entry (section 3.2, check 6) and must be issued again.
- *Registry signing keys*: a new authority statement, with a higher version; no software update.
- *Root keys*: a statement listing the new root keys, signed by the old and by the new ones. An authenticator which
  cannot follow this chain, and any recovery from a root key compromise, needs a software update with new pinned
  keys: this update path rests on the software publisher.

The keys of an entry and of the authority are used for nothing else (section 5.1).

### 4.5 The email address as identifier

The email address is a good human-facing identifier and lookup key, but it is not a security binding by itself: the
binding between the address and the keys is the registry authority's signature, given after the authority has
checked the address at enrollment. A mailbox check alone proves little: whoever controls the mailbox or its domain
at that moment can enroll, and a look-alike domain passes it. Rules worth fixing:

- the authority records how each identity was verified, at least "mailbox only" or "organization verified" (the
  organization exists, and the applicant acts for it), and the authenticator shows this level;
- one active entry per address; addresses, names and organizations are restricted to a character set without
  confusable characters (for example ASCII addresses and domains), and the authority refuses a name or a domain
  which resembles the one of an existing entry;
- the address of a revoked entry is not silently reused for new keys: a key change is shown as such to key guardians;
- the registry is public, so personal addresses of requesters (lawyers, officers...) become public: functional
  addresses of organizations (for example `revelations@lawfirm.example`) are preferable.

The stable identifier used in protocol messages and cryptainers stays the trustee uid; the email address is what the
key guardian reads.

### 4.6 What the key guardian sees and decides

Before accepting, the authenticator shows, from the verified registry entry and the signed request only:

- the requester trustee's name, organization, email address (the domain set apart), verification level, enrollment
  date and key fingerprints;
- whether it already answered this trustee, and whether the trustee's keys changed since then, endorsed or not; a
  first request from a trustee, and a recently enrolled trustee, are marked as such;
- the description, the creation and expiry dates, and for each cryptainer its name, uid and metadata, with the
  number of keys asked;
- a **request verification code**, derived from the request digest, which the revelation station shows too. The key
  guardian can call the requester on a number they already know and compare it: a matching code authenticates the
  whole request (trustee, key fingerprints, ephemeral keys, description) without relying on the registry, so it
  also defeats a compromised registry authority. The code must hold at least 80 bits (for example 16 base32
  characters), because an attacker who sees the real request can try many forged bodies offline to match a short one.

The key guardian accepts or rejects. They cannot verify that a cryptainer name or uid designates the recording they
think of: only the cryptainer metadata are bound to the key (sections 3.2 and 4.8).

The response is only ever aimed at the trustee which signed the request. An earlier version of this report let the
key guardian aim it at another trustee of their local whitelist (for example the requester's lawyer); this is
dropped, since such a trustee holds neither the pending request record nor the ephemeral private keys, and nothing
would bind the response to a request it issued. The lawyer issues the request.

The gateway can no longer change which trustee a request designates without breaking its signature. It can submit
other requests, signed by another registered trustee which cooperates with it; the key guardian then sees that
other identity, and the separation of section 4.3 is what keeps the gateway from getting a whitelisted entry for
itself.

### 4.7 Ephemeral key layers and forward secrecy

With registry keys, a later compromise of the requester trustee's private keys would expose every past response
that was kept, on the gateway or by someone recording the network. Hence the ephemeral key layers of the template:

- the requester generates one or two keypairs per request (ECIES_X25519, and ML_KEM_768 so that the layer also
  resists an attacker who later has a quantum computer), and puts the public keys in the signed request. The
  gateway cannot swap them without breaking the signature, so the layer also protects against the gateway. In the
  first version of this proposal the ephemeral key was relayed unsigned: swapping it gave the gateway nothing
  directly, but made the response undecryptable without anyone knowing why, and left no protection against a later
  compromise by the gateway itself;
- the ephemeral private keys live in the pending request record, protected by the passphrase of the requester
  trustee keystore, and are deleted once the response is verified, or once the request expires;
- since the decryptor needs the revealed key structs again at each later decryption, the revelation station keeps
  the verified response payload, re-encrypted for the registry keys of the requester trustee alone, in its own
  storage (section 3.4, step 6). The current decryptor reads responses from the gateway at each decryption, so it
  could never delete a response key;
- the gateway deletes response cryptainers once acknowledged, or after a retention period.

What this gives: someone who obtains the long-term private keys of a requester trustee, and the responses kept by
the gateway or recorded on the network, cannot read these responses once the ephemeral private keys are deleted.
What it does not give: protection of the local copies of the revelation station, which are as safe as the station
and the trustee's passphrase; and protection while a request is pending, since the ephemeral private keys then
exist on the station.

### 4.8 Remaining risks and mitigations

- **Compromise of the registry authority**: with a registry signing key, an attacker can whitelist a trustee of its
  own or swap the keys of an existing one, and submit requests under that identity; no cooperation of the gateway
  is needed if submission stays open. Mitigations: offline root keys and short-lived statements (section 4.4), the
  optional k of n authorities, the public chain of registry versions, which lets anyone watch for unexpected
  entries, the authenticator's memory of known trustees, and the verification code of section 4.6. A key guardian
  who answers a trustee they never dealt with, without comparing the code, remains exposed: accepted risk.
- **Revocation delay**: a revoked trustee stays accepted until the authenticator gets the next registry version, at
  most one validity period (section 4.4).
- **A registered trustee who lies**: the registry proves an identity, not a right to the recordings. A registered
  trustee can sign a false justification; the key guardian's judgment is the only safeguard, and the signed request
  is the evidence afterwards.
- **Which recording a key belongs to**: a key struct holds the cryptainer metadata but neither the cryptainer uid
  nor its name (specification, lines 125-133), so a requester can present the key of one recording under the name
  of another when their metadata are equal, for example both empty. Recorders should put identifying metadata in
  their cryptainers; accepted risk for existing ones.
- **Key guardians' signature keys learned from the gateway**: see section 5.3.
- **Metadata**: the gateway still reads the fields listed in section 3.3.
- **Denial of service**: the gateway can still drop requests or responses, and make up rejections for requesters
  which do not require signed ones; this proposal does not address availability.
- **Clocks**: expiry checks rely on the clock of the authenticator. A clock set back accepts expired documents; the
  version counters still hold.
- **Compromise of the revelation station**: out of scope, since it legitimately receives the symkeys.

### 4.9 Consequences on the components

- **Gateway**: `submit_revelation_request()` takes the signed request instead of the response public key. The
  gateway hosts a copy of the signed registry for convenience (for example a `get_requester_trustee_registry()`
  JSON-RPC method returning the signed documents as is), but it is not its authority, and not its only source.
- **Authenticator**: fetches and verifies the registry, keeps the last version accepted, the known trustees and the
  digests of the requests it handled, verifies each request, shows the trustee identity and the verification code,
  checks the metadata of each key struct, signs the response, and takes the response keys from the registry and the
  signed request only. It gets a response signature keypair (section 5.3).
- **Requester and revelation station**: enroll their requester trustee in the registry once; the station holds its
  keystore, signs requests, keeps the pending request records and the local copies of the verified responses.
- **Registry authority**: a new role, with its own enrollment procedure (email check, identity check), root and
  registry signing keys, and a publication schedule; who runs it is an organizational choice as much as a technical
  one.

## 5. Authenticity and binding of requests and responses

The first version of this report only noted that the authenticator "could sign the payload digest
(`payload_signatures` of the cryptainer)". The review found that both directions need a signature for the goals of
section 2.3, and that the signature confs of the cryptainer cannot carry them.

### 5.1 Signature construction

One construction for the four signed documents (request, response, registry version, authority statement):

- the body is serialized once, in WA-CBOR, by its author; it is stored and relayed as bytes, and a verifier checks
  the signature over the bytes it received before parsing them. Nothing is re-serialized to verify;
- the signed value is `SHA-512(tag || 0x00 || body)`, a 64-byte digest, where `tag` is an ASCII string proper to the
  document type and its version: `wa-revelation-request-v2`, `wa-revelation-response-v2`,
  `wa-requester-trustee-registry-v1`, `wa-registry-authority-statement-v1`. A signature of one document type can
  thus never be presented as one of another type. For a request, this digest is the `revelation_request_digest`;
- it is signed with `sign_message()` and verified with `verify_message_signature()`
  (`src/wacryptolib/signature.py:30` and `:57`), with the algorithms wacryptolib has: ECC_DSS, RSA_PSS and
  ML_DSA_65 (DSA_DSS is not proposed). `sign_message()` signs `SHA-512(message || timestamp)`, the timestamp
  being written in ASCII decimal digits. The message has a fixed length of 64 bytes here, and a verifier of these
  documents refuses a `signature_timestamp_utc` which is not an integer (`verify_message_signature()` does not
  check its type, `signature.py:75`), so that the limit between the two is never ambiguous. This timestamp is not
  relied on: the dates which count are those of the signed body;
- a signer holding several signature keys (for example ECC_DSS and ML_DSA_65) signs with all of them. A verifier
  requires a valid signature for every key whose algorithm it implements, and at least one;
- **dedicated keys**: these keys sign nothing else. In particular they are never the key of a
  `payload_signature_trustee`: `TrusteeApi.get_message_signature()` signs any message of at most 128 bytes it is
  given (`src/wacryptolib/trustee.py:224-242`), so a key reachable through it would sign a forged request digest;
- **passphrase**: these private keys are protected by the keystore passphrase, like decryption keys. They are
  unlocked with `load_asymmetric_key_from_pem_bytestring()` and used with `sign_message()` directly, since
  `get_message_signature()` only loads unprotected keys (`trustee.py:238-239`).

Why not the signature confs of the cryptainer (`payload_plaintext_signatures`, or the `payload_signatures` named by
the first version, which is the legacy name of the ciphertext ones): the flightbox ports reject them
(specification, lines 1417-1418 and 1450-1451); `authenticator` trustees cannot sign (lines 564-565), and a
`local_keyfactory` signer would be verified against the decryptor's own keyfactory; a plaintext signature conf
stores the digest of the plaintext in clear (lines 134-140); and these signatures cover the payload digest only,
not the metadata nor the key layers. A signature inside the encrypted payload needs none of this, and the gateway
cannot strip it.

### 5.2 Authenticity of the request, for the key guardian

The request is signed by the signature keys of the requester trustee, as listed in the verified registry entry
(section 3.2, checks 3 and 4). Consequences:

- the gateway can no longer forge a request, nor alter the description, the designated trustee, the ephemeral keys,
  the expiry date or the list of symkeys of a real one (G2);
- nobody can name a registered trustee without holding its signature key, so a key guardian is not shown a
  reputable identity by someone else, and a trustee does not receive key material it never asked for;
- a request is bound to one key guardian (`authenticator_keystore_uid`), one registry and one set of response keys;
  it expires; and the authenticator remembers the digests it handled, so the gateway cannot present again a request
  that was rejected, or one whose circumstances have changed;
- the signed request is evidence of who asked for what, and why.

The signature does not prove that the justification is true (section 4.8).

### 5.3 Authenticity of the response, for the decryptor

Anyone can encrypt to the public keys of a requester trustee, since the registry is public, and the gateway knows
every `keystore_secret`: without more, it could build a response cryptainer of the right shape, with wrong keys or
made-up statuses, and mark the request as accepted. Hence:

- the authenticator signs `revelation_response_body` with its **response signature keys**, new keypairs of its
  keystore, published with its public keys. The signature is placed inside the encrypted payload, next to the body:
  sign, then encrypt, the signed body naming its recipient (`requester_trustee_keystore_uid`) and the request, so
  that a signed body cannot be re-encrypted to someone else and pass as a response to them;
- the decryptor verifies the signature with the signature public key it holds for this key guardian, in the foreign
  keystore `authenticator_keystore_uid` of its keystore pool. A response of format 2.0 always carries signatures,
  and one without a valid signature is refused.

Where the verification key comes from decides what the signature is worth:

- imported out of band with the key guardian's keystore (from the authenticator device, as recorders can do): the
  signature authenticates the key guardian against everyone, the gateway included;
- fetched from the gateway (`get_public_authenticator()`): trust on first use. The decryptor pins it, and refuses
  a response signed by another key until its user accepts the change. A gateway which lies from the first fetch
  can forge signatures, as it could have swapped the key guardian's encryption keys before any recording
  (section 2.4).

Existing authenticators have no signature key: they generate one when their software is updated to this protocol.
A requester which imported such a keystore earlier only holds its encryption keys, and gets the signature key
either way above. `set_public_authenticator()` refuses to update a published keystore (`core.py:96-98`) and only
accepts cipher algorithms (`core.py:377`), so publishing a signature key needs a new gateway method.

What a gateway which lied about the signature key can do is limited: the genuine response is encrypted for the
requester trustee, so the gateway can neither read it nor sign it again; it can only replace it with a response
whose key structs it made up. With an authenticated payload cipher in the cryptainer to decrypt, such key structs
only make the decryption fail, which the gateway can cause anyway by dropping the response. For cryptainers whose
payload ciphers are all AES_CBC, a wrong key gives a padding error or garbage, and the standard decryptor only
warns (specification, lines 106-124): for these, the signature is the only protection of the plaintext, and the
decryptor reports as an error a response whose verification key was learned from the gateway.

### 5.4 What binds a response to its request

The decryptor accepts a response only if all of the following hold; each value is compared with the pending request
record, never with a value returned by the gateway:

- the `cryptainer_metadata` of the response cryptainer, and the copy in every key struct of its key layers, hold
  the request digest of the record (sealed by the AEAD of ECIES_X25519 and ML_KEM_768 layers; the chunks of an
  RSA_OAEP layer can be spliced, which the signed body below covers);
- in the signed body: `revelation_response_format` is the expected one; `revelation_request_digest` is the digest
  of the record; `authenticator_keystore_uid` is the key guardian the request was sent to;
  `requester_trustee_keystore_uid` is the trustee of the record; `response_public_keys` lists exactly the ephemeral
  and registry keys of the request, in order, and matches the key layers of the cryptainer;
- the creation date of the response is not before the one of the request, and not in the future;
- every result designates request data of the recorded request, at most once.

This rules out: a response replayed for another request, or for another requester or key guardian; results moved
from one response to another; a response built with fewer or weaker key layers; a response to a request the
requester never made. The `registry_version` of the body tells the requester which registry the key guardian
relied on, for example an old one that the gateway kept serving.

### 5.5 Downgrade to the current protocol

The gateway relays both formats during the migration, and it can strip the new fields of a request, so that an
authenticator sees a request in the current format, with a response key chosen by the gateway. Rules:

- the format version is inside the signed request and the signed response; a party never infers the format from
  the presence of fields, nor from a field next to the signed bytes;
- an authenticator which implements the new format refuses requests in the current one by default. A key guardian
  may allow them in the settings, each such request then carrying a warning that its recipient cannot be verified;
  the setting disappears at a date announced in advance;
- a requester which recorded a request of format 2.0 never accepts a response in the current format for it, and
  never falls back to the current format on the word of the gateway (for example "this authenticator is too old");
  a fallback is an explicit choice of its user, with the same warning;
- algorithms cannot be downgraded within the new format: the response keys are in the signed request and in the
  signed response, both sides compare them with the registry, and no key layer is ever skipped (section 3.2).

## 6. Costs and risks

- **Compatibility**: the kivy and flet authenticators and the deployed decryptors use the current protocol. The
  gateway would carry both formats for a while, under the rules of section 5.5; the decryptor would read both.
- **Scope**: three repositories change: the gateway (witness-angel-server), this one (decryptor, the signed
  documents and their verification, the registry acceptance rule, and a `build_revelation_response_cryptainer()`
  helper shared by all authenticators, so that the template lives in one place), and the authenticators and
  revelation stations (witness-angel-suite).
- **Gateway validation** becomes structural (is this a valid cryptainer, of the template shape?). The gateway can
  no longer check the content per item, but it cannot really check it today either, since the data are encrypted.
- **Validation burden on the authenticator**: the checks of section 3.2 and the acceptance rule of section 4.4,
  before building the cryptainer, where it only checks the response key algorithm today. It also keeps state: the
  registry, the known trustees, the requests handled.
- **State and passphrase on the revelation station**: pending request records, local copies of the responses, and
  the passphrase of the requester trustee typed to sign each batch of requests and to open the responses.
- **Signature keys for key guardians**: existing authenticators have RSA_OAEP keys only
  (`authenticator_services.py:26-27`); they need a new keypair, and a way to publish it (section 5.3).
- **Registry**: a new piece of infrastructure and a new role (section 4.9), in which requesters must enroll before
  their first revelation, and which must publish a new version at each validity period, without fail: an expired
  registry stops every revelation (section 4.4).

## 7. Side findings, worth fixing either way

- **Algorithm validation**: the gateway schemas validate `revelation_response_key_algo` and the `key_algo` fields
  with `SUPPORTED_CIPHER_ALGOS` (`witness-angel-server/src/waserver/apps/wagateway/core.py:354`, `:362` and `:377`,
  in `REVELATION_REQUEST_INPUT_PARAMETERS_SCHEMA` and `PUBLIC_AUTHENTICATOR_SCHEMA`). That list includes the
  symmetric algorithms (AES_CBC, AES_EAX, CHACHA20_POLY1305), so for example a revelation request with
  `revelation_response_key_algo="AES_CBC"`, or a published authenticator key with `key_algo="AES_EAX"`, is
  accepted. These fields should be validated with `SUPPORTED_ASYMMETRIC_CIPHER_ALGOS`.
- **Listing of a requester's requests**: `list_requestor_revelation_requests()` needs a secret of the requester, and
  `revelation_requestor_uid` should leave the fields sent to authenticators (section 1; `core.py:180`,
  `serializers.py:114`).
- **Metadata check in the authenticators**: `check_key_struct_metadata()` should be called before returning a key
  struct, in the current protocol too (section 1).
- **Missing limits**: the description, the cryptainer names and the number of symkey decryption requests have no
  maximum in the gateway schemas ("FIXME SET MAX LENGTH?" at `core.py:358` and `:370`).

## 8. Security review of 2026-12-27: weaknesses found

Each weakness of the design as it stood before this review, by decreasing severity, with what the amended design
does about it.

- **W1, critical. Downgrade to the current protocol.** The format was selected by the presence of fields which the
  gateway relays; stripping them made the authenticator answer to a key of the gateway. *Fix*: signed format
  version, refusal by default, no silent fallback (section 5.5). *Residual*: key guardians who allow the current
  format during the migration.
- **W2, high. Requests not authenticated.** The gateway, or anyone using the open submission method, could forge a
  request or rewrite the description, the designated trustee and the symkey list of a real one. *Fix*: request
  signed by the requester trustee, verified against the registry, the authenticator using only signed fields
  (sections 3.1, 3.2, 5.2).
- **W3, high. Stale registry.** "Refuse a version older than the last one seen" protects neither a new or restored
  authenticator nor one from which new versions are withheld; the expiry date was listed but not enforced, and the
  signature format was undefined. *Fix*: signed bodies, acceptance rule, short validity, fail closed, two sources
  (section 4.4). *Residual*: a revocation takes up to one validity period.
- **W4, high. Registry authority as a single key.** One key, no rotation or recovery path, no way to notice a rogue
  entry. *Fix*: offline root keys and rotating registry signing keys, optional k of n authorities, chained public
  versions, pinning of known trustees, verification code (sections 4.4, 4.6). *Residual*: section 4.8.
- **W5, high. Responses can be forged.** Anyone can encrypt to registry keys, and the gateway can mark a request
  accepted. *Fix*: response signed inside the payload (section 5.3). *Residual*: a signature key first learned from
  the gateway is trusted on first use, which matters for cryptainers without an authenticated payload cipher.
- **W6, medium. Response not bound to its request.** The `revelation_request_uid` is chosen by the gateway and sat
  in cleartext metadata; nothing named the key guardian, the recipient or the keys used. *Fix*: request digest and
  binding fields in the signed body and in the key structs, compared with a local record (sections 3.4, 5.4).
- **W7, medium. Decryptor trusting the shape of a cryptainer supplied by the gateway.** The standard
  `decrypt_payload()` follows the trustees named in the cryptainer. *Fix*: template check before any key operation
  (section 3.4, step 2).
- **W8, medium. Ephemeral key outside the authenticated data, and never deletable.** The gateway could swap it
  (silent failure, no forward secrecy against the gateway), and the decryptor needs response keys forever. *Fix*:
  ephemeral keys in the signed request, local copy of verified responses, deletion (section 4.7).
- **W9, medium. Identity proofing reduced to a mailbox check; look-alike identities.** *Fix*: verification levels,
  restricted character set, refusal of resembling entries, first-contact and key-change warnings, verification
  code (sections 4.5, 4.6). *Residual*: a key guardian who does not read the identity.
- **W10, medium. Response aimed at another trustee than the one of the request.** It broke the binding and the
  ephemeral layer. *Fix*: removed (section 4.6).
- **W11, medium. Authenticator decrypting without checking the key struct.** The key guardian could be shown one
  cryptainer and release the key of another. *Fix*: metadata check, `METADATA_MISMATCH` (section 3.2). *Residual*:
  cryptainers with equal metadata (section 4.8).
- **W12, medium. Signatures as first sketched.** Cryptainer signature confs are unavailable in the ports, expose a
  plaintext digest, and the trustee API signs with unprotected keys and signs any digest. *Fix*: section 5.1.
- **W13, medium. Requestor uid usable by key guardians to list a requester's requests.** *Fix*: requester secret,
  uid no longer sent to authenticators (sections 3.3, 7). *Residual*: the gateway itself sees everything it stores.
- **W14, low. Replay of a real request.** *Fix*: expiry date, target key guardian in the signed body, digests of
  handled requests (sections 3.1, 3.2).
- **W15, low. Spam and oversized messages.** Open submission, no limits. *Fix*: limits, signature filter and rate
  limit on the gateway, invalid requests hidden by the authenticator (sections 3.2, 3.3). *Residual*: denial of
  service by the gateway.
- **W16, low. Statuses and rejections made up by the gateway.** *Fix*: authoritative statuses inside the signed
  response, optional signed rejection (sections 3.2, 3.3).
- **W17, low. Metadata read by the gateway.** *Residual*, with a possible extension (sections 3.3, 9).
- **W18, low. Stolen authenticator without passphrase.** The thief can list and reject requests with the
  `keystore_secret`, as today, but can neither decrypt nor sign, the signature keys being passphrase-protected
  (section 5.1). *Residual*: accepted, as today.
- **W19, not addressed here. Key guardians' public keys served by the gateway** (section 2.4).

## 9. Possible next steps and open questions

1. Fix the side findings of section 7 in the gateway and the authenticators (independent, small).
2. Write an OpenSpec change in this repository for the signed request and response documents, the response
   cryptainer template and the decryptor side, with the gateway migration and the rules of section 5.5.
3. Specify the registry (documents, acceptance rule, entry format, fingerprints) in the same OpenSpec change or in
   a separate one.

Decisions needed from the project owner first:

- **Who runs the registry authority**, given that it must be independent from the gateway operator (section 4.3),
  and whether authenticators require one authority or k of n.
- **Validity period of a registry version** (section 4.4): shorter means faster revocation, and a more frequent
  signing duty whose failure stops every revelation.
- **Identity verification levels** (section 4.5): what the authority checks, and whether "mailbox only" entries are
  accepted at all.
- **Migration** (section 5.5): whether new authenticators may still answer requests in the current format, and
  until when.
- **Key guardians' signature keys** (section 5.3): whether trust on first use through the gateway is acceptable, or
  whether these keys, and the key guardians' encryption keys with them, need an authenticated channel of their own.
  Also whether a durable, transferable proof that a key guardian released a key is wanted at all: a signature gives
  the requester such a proof.
- **Verification code** (section 4.6): optional, or required for a first request from a trustee.
- **Encrypting requests for the key guardian** (section 3.3), to hide descriptions and cryptainer names from the
  gateway: in this change, or later.
