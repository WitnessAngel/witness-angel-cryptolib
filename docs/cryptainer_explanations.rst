
Discover cryptainers
============================

Overview
+++++++++++++++++++++++++++++++++

A **cryptainer** is a flexible, recursive structure dedicated to hybrid encryption. Each piece of data is encrypted one or several times in a row, and the "keys" (random symmetric keys, or shards obtained from a shared secret algorithm) used for these encryption operations become themselves pieces of encryptable data, thus repeating the process.

This gives a tree of protected data, in which the leaves are "trustees" relying on asymmetric (public key) encryption algorithms to protect intermediate "keys", and thus secure the encrypted payload.

This structure allows for some nice features:

- Fine-grained permission system: a complex mix of "mandatory" and "optional" trustees can protect the data together
- Auditability: chosen algorithms and other metadata are clearly exposed, allowing anyone to check that security level is sufficient
- Evolutive encryption: if some algorithms become unsafe, or if a storage wants to add an additional level of safety, it is easy to strengthen the cryptainer by adding some layers of encryption/signature in chosen parts of its tree.

The structure of a cryptainer is driven by a configuration tree called a **cryptoconf**.

A cryptoconf actually defines the *skeleton* of a cryptainer. During encryption, this structure will be filled with ciphertexts, integrity tags, signatures, and miscellaneous metadata to become the actual cryptainer.

Here is an example of medium-complexity cryptoconf::

    +---------+
    | payload |
    |cleartext|
    +---------+
         |
         |
  [AES-EAX CIPHER] <-[RSA-OAEP CIPHER]- [KEY-GUARDIAN "witnessangel.com"]
         |
         v
   +------------+
   |  payload   | <-[RSA-PSS SIGNATURE]- [KEY-GUARDIAN: "Paul Dupond"]
   |ciphertext 1| <-[ECC_DSS SIGNATURE]- [KEY-GUARDIAN: Local Device]
   +------------+
         |                                       _
         |                                      /  <-[RSA-OAEP CIPHER- [KEY-GUARDIAN: "John Doe"]
  [AES-CBC CIPHER] <-[SHARED-SECRET (2 on 3))-  -- <-[RSA-OAEP CIPHER- [KEY-GUARDIAN: "Jane Doe"]
         |                                      \_ <-[RSA-OAEP CIPHER- [KEY-GUARDIAN: "Jack Doe"]
         v
   +------------+
   |  payload   |
   |ciphertext 2|
   +------------+

In this custom cryptosystem:

- the sensitive payload is first encrypted by AES-EAX, then by AES-CBC.
- The randomly-generated symmetric keys used for these symmetric encryptions are then protected in different ways.
- The first one is encrypted with the public key of the key guardian server "witnessangel.com".
- The second one is split into 3 "shards", each protected by the public key of a different member of the family Doe.
- Two timestamped signatures are stapled to the cryptainer, both applied on the intermediate ciphertext (so they will only be verifiable after the outer AES-CBC layer has been decrypted)


Encrypting data into a cryptainer
+++++++++++++++++++++++++++++++++++++++++


Encryption/signature of the payload
----------------------------------------

The first "pipeline" of encryption has a special status, because it deals with the protection of the initial data (audio, video, or any other medium/document), called "payload" in our terminology.

This payload can have a very large size, and it is the actual, sensitive information to secure against reading and modification.

So for this first layer of encryption:

- The payload ciphertext can be stored apart from the cryptainer tree (we then call it an "offloaded payloaded")
- Only symmetric ciphers are allowed, since asymmetric ones are slow and often insecure when handling big inputs
- The resulting ciphertext can be signed and timestamped by one or more trustees (the initial payload can't be signed, for now, as this might leak information about its content)


Encryption of the keys
----------------------------------------

At each level of the rest of the recursive cryptainer tree, the currently considered "key" goes through its own pipeline of encryption. Each node of this pipeline receives as cleartext the ciphertext of the previous node, and can be one of one of these type:

- a shared secret: "splits" the data into N shards, with M of them required to reconstitute the data; each shard is then encrypted through its own pipeline
- a symmetric cipher: encrypts the data using a randomly generated key, which is then encrypted through its own pipeline
- an asymmetric cipher: encrypts the data using a public key owned by a "trustee"; this ends the recursion on that branch of the cryptainer


Different modes of encryption processing
-------------------------------------------

If a payload of cleartext data is available, it can be encrypted and dumped to file in a single pass; however this can consume a lot of CPU and RAM on the moment.

As an alternative, the cryptolib supports on-the-fly encryption of data chunks transmitted during a long recording.

For that, we must setup a recording toolchain consisting of:

- sensors which get pushed, or at the contrary go pull, recorded chunks from hardware
- aggregators which combine data chunks into proper cleartext media/documents
- a pipeline which consumes cleartext data chunk by chunk, encrypts it, and streams it to disk (as an offloaded ciphertext, or as the chunks of a flightbox file)

In this scenario, the cryptainer structure is initialized at the beginning of the recording, and remains in a *pending* state. At the end of the recording, integrity tags and payload signatures get added to this work-in-progress cryptainer, and it becomes complete.


Storing cryptainers in files
+++++++++++++++++++++++++++++++++++++++++

A cryptainer can be stored on disk in three layouts, chosen by the suffix of its filename (matched in any letter case):

- ``<basename>.crypt.json``: an Extended JSON document, with its payload ciphertext either inline, or offloaded into a separate file ``<basename>.crypt.json.payload``
- ``<basename>.crypt.cbor``: the same, as a WA-CBOR document, with an optional ``<basename>.crypt.cbor.payload`` file
- ``<basename>.flightbox``: a "flightbox file", a single file holding the cryptainer document and its payload ciphertext, and never accompanied by a payload file

The legacy suffix ``.crypt`` still designates Extended JSON cryptainers, but is no longer used for new files. While a cryptainer is being written by an encryption stream, its file bears the temporary suffix ``~`` (e.g. ``video.mp4.flightbox~``), and gets its final name once complete.

A flightbox file is a CBOR sequence (RFC 8742): a label identifying the format, then the cryptainer document as it is when the recording starts (the "head", holding the wrapped keys), then the payload ciphertext as a series of CBOR byte strings ("chunks"), then the complete cryptainer document (the "tail", holding integrity tags and signatures)::

    +-------+------+---------+---------+-----+---------+------+--------------+
    | label | head | chunk 1 | chunk 2 | ... | chunk N | tail | amendments.. |
    +-------+------+---------+---------+-----+---------+------+--------------+

Bytes are only ever appended to such a file, so that a recording which gets interrupted (power cut, full disk...) still holds its keys and the ciphertext written so far; later documents ("amendments") may be appended to add signatures. The documents are WA-CBOR, so a flightbox file is the natural choice for big or streamed payloads: its ciphertext is stored raw, and no second file has to be kept along with it. Its normative specification is ``docs/specifications/flightbox_file_format.md``.

When a flightbox file is loaded, the cryptainer returned is its last complete document, with the ciphertext of its chunks. Its documents are checked against each other (they must only differ by the fields filled at the end of the recording, and amendments may only add signatures), and damaged parts are tolerated where it makes sense: a file whose label or head is damaged is refused, but a file cut during a write, or holding garbage after its valid items, is loaded with what precedes the damage. Each such problem is a "finding", of warning or error criticity, which is always logged.

To get these findings along with the decryption results, give the same :class:`wacryptolib.cryptainer.OperationReport` to the loader and to the decryptor, through their ``operation_report`` argument: findings are added to it as entries of type ``FLIGHTBOX_FILE_ERROR``, before the entries of the decryption. The payload is still decrypted with the last complete document, even when documents disagree::

    operation_report = OperationReport()
    cryptainer = load_cryptainer_from_filesystem("video.mp4.flightbox", operation_report=operation_report)
    payload, operation_report = decrypt_payload_from_cryptainer(
        cryptainer, keystore_pool=keystore_pool, operation_report=operation_report)

A flightbox file is not a document: reading it as an Extended JSON or WA-CBOR document (e.g. as a cryptoconf) fails with an error stating that it is a flightbox file.


Decrypting data from a cryptainer
+++++++++++++++++++++++++++++++++++++++++

Like in any layered encryption structure, decryption has to be performed from the outer shell to the core of the cryptainer.

This means that each key encryption pipeline is rolled back to recover a cleartext "key", which is in turn used to roll back the pipeline below it.

Along the way, payload integrity is verified thanks to both ciphertext signatures (checked via the public key of the related trustee), and integrity tags/macs (built in each symmetric or asymmetric cipher).

Since the leaves of the cryptainer tree are protected by trustees, they require external operations to be decrypted.

- "Local Key Factory" trustees are the easiest: their generated-on-demand keypairs have no passphrase protection on their private keys, so as long as these private keys are present (typically, on the recording device), decryption will succeed.
- "Server" trustees rely on keypairs generated-on-demand on a remote server (typically without passphrase protection of private keys). These trustees require decryption authorization requests to be submitted in advance to the server. When these permissions are then granted by an administrator, the server will accept to decrypt "key" ciphertexts submitted during the subsequent decryption operation.
- "Authenticator" trustees are individual key guardians having generated their own digital identity, with a set of keypairs protected by their (secret) passphrase. There are two ways to achieve decryption with them : either import their private keys locally and ask for their passphrase (low security), or send a secure key exchange request on a common web registry, which key guardians will then accept/reject from their own Authenticator device (high security).

**Known limitations**: As of today, the wacryptolib decryptor works in a single pass, and doesn't support partial decryption of cryptainers. It means that all "leaves" of the cryptainer tree must be unlocked in advance, by their relevant trustee. In practice, it means that all "Authenticator" trustees should be at the end of their "key" encryption pipeline, else they do not have access to the "key" ciphertext which must be sent as part of a decryption authorization request (so only the direct input of a passphrase would work). So instead of stacking 3 authenticator-backed RSA-OAEP encryptions in a row, for example, it is better to stack 3 symmetric ciphers (like AES-CBC or ChacCha20), and then protect each of their 3 randomly generated symkeys with a single authenticator-backed asymmetric encryption.


Noteworthy fields of a cryptainer
++++++++++++++++++++++++++++++++++++++

The `cryptainer_uid` field, located at the root of a cryptainer, uniquely identifies it.

The `keychain_uid` field, located nearby, can on the contrary be shared by several cryptainers, which thus end up targeting a common keychain of keypairs held by trustees (these keypairs being differentiated by their key-algo value).
However this default `keychain_uid` can also be overridden deeper in the configuration tree, for each asymmetric cipher node.

A `metadata` dict field can be used to store miscellaneous information about the cryptainer (time, location, type of recording...).
