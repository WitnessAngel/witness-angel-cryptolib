# trustee-private-key-unlocking Specification

## Purpose

Defines how trustees unlock passphrase-protected private keys during decryptions and authorization requests: which
passphrases are tried, how long unlocked keys are kept, what is reported when no passphrase fits, and how many
passphrases one request may carry.

## Requirements

### Requirement: Passphrases tried on a private key
To unlock a private key, a trustee SHALL first try it without passphrase, then each passphrase given, in order, each
distinct value once, and SHALL use the first that succeeds. When none succeeds, it SHALL raise a key loading error
naming the key and the number of passphrases given.

#### Scenario: Right passphrase after wrong ones
- **WHEN** a key protected by passphrase "good" is unlocked with the passphrases "bad", "bad", "good"
- **THEN** the key is unlocked, "bad" having been tried only once

#### Scenario: No passphrase fits
- **WHEN** a key protected by passphrase "good" is unlocked with the passphrases "bad1" and "bad2"
- **THEN** a key loading error is raised, naming the keychain uid and key algorithm, and stating that 2 passphrases
  were given

### Requirement: One unlock per key and decryption
Within one decryption of a cryptainer, the library SHALL unlock each private key of a local or imported trustee at
most once, however many key ciphertexts of the cryptainer use it. Keys of distinct trustees SHALL never be mixed, even
under the same keychain uid and algorithm.

#### Scenario: Shards under one authenticator key
- **WHEN** a cryptainer of 3 payload layers, each a 2-of-2 shared secret whose shards are encrypted with the same
  passphrase-protected authenticator key, is decrypted with 3 passphrases, the right one last
- **THEN** the payload is decrypted, and the key was derived from passphrases 3 times, not 18

#### Scenario: Same keychain in two authenticators
- **WHEN** a cryptainer uses keys of the same keychain uid and algorithm in two authenticators with distinct
  passphrases, and is decrypted with the passphrases of both
- **THEN** each key ciphertext is decrypted with the key of its own authenticator

### Requirement: Failed unlocks reported per key ciphertext
When a key cannot be unlocked with the passphrases given, a decryption SHALL NOT try these passphrases again on that key
during the same call. It SHALL report each key ciphertext which needed that key as it does today: one asymmetric
decryption error entry per key ciphertext, with the same message.

#### Scenario: Wrong passphrases on two shards
- **WHEN** a cryptainer whose payload layer needs two shards encrypted with the same authenticator key is decrypted
  with wrong passphrases only
- **THEN** the report holds a "Could not load private key" entry for each of the two shards, and the key was tried
  with each passphrase once

### Requirement: Unlocked keys do not outlive their call
The library SHALL drop every unlocked key and every failed unlock it remembered when the decryption or authorization
request which unlocked it returns or raises. Two calls SHALL never share them, whether they run one after the other,
concurrently, or on the same decryptor or trustee object.

#### Scenario: Next decryption unlocks again
- **WHEN** the same cryptainer is decrypted twice with the same passphrases
- **THEN** each decryption unlocks the key once

#### Scenario: Decryption interrupted by an error
- **WHEN** a decryption raises after unlocking a key, for instance on an invalid cryptainer part or an interrupt
- **THEN** no reference to the unlocked key is kept by the library after the call

### Requirement: Trustee services keep no unlocked key between requests
A trustee API object serving several requests, such as a webservice trustee, SHALL keep no unlocked key from one
request to the next. Within one request, it SHALL unlock each keypair at most once. It SHALL check the decryption
authorization of a keypair at each request, whether its key is unlocked already or not.

#### Scenario: Two requests to a long-lived trustee
- **WHEN** a trustee API object answers two decryption requests for the same passphrase-protected key
- **THEN** the key is unlocked for each request, and nothing is kept by the object after each answer

#### Scenario: Duplicate keypairs in one authorization request
- **WHEN** an authorization request lists the same keypair twice, with passphrases
- **THEN** the key is unlocked once, and the keypair is reported as accepted twice

### Requirement: Passphrases per request bounded for trustee services
A trustee API object SHALL refuse a decryption or authorization request carrying more than 10 passphrases by
default, with a validation error stating the limit, before fetching any key or deriving anything. The limit SHALL be
configurable when the trustee is created, or disabled.

#### Scenario: Too many passphrases
- **WHEN** a trustee API object with the default limit receives a decryption request with 11 passphrases
- **THEN** it raises a too-many-passphrases validation error stating the limit of 10, and no key is read or derived

#### Scenario: Limit raised by the service
- **WHEN** a trustee API object created with a limit of 20 receives an authorization request with 15 passphrases
- **THEN** the request is processed

### Requirement: Malformed passphrase lists refused
A trustee API object SHALL refuse, with a validation error and before any derivation, passphrases which are not a list
or tuple of str or bytes, whether or not assertions are enabled.

#### Scenario: Passphrase sent as a single string
- **WHEN** a trustee API object receives a decryption request whose passphrases are the string "password"
- **THEN** it raises a validation error, instead of trying each character as a passphrase

### Requirement: Local decryptions not bounded
A decryption SHALL NOT limit the number of passphrases tried on the keys of local keyfactory and imported
authenticator trustees, whose caller holds the keys and pays the cost.

#### Scenario: Many local passphrases
- **WHEN** a cryptainer encrypted for an imported authenticator is decrypted with 30 common passphrases, the right
  one last
- **THEN** the payload is decrypted

### Requirement: Remote refusal reported
When a remote trustee refuses a decryption request for too many passphrases, the decryption SHALL report it as an
asymmetric decryption error entry naming the trustee, and SHALL go on with the other key ciphertexts.

#### Scenario: Remote trustee with a lower limit
- **WHEN** a cryptainer with a remote trustee is decrypted with more passphrases for that trustee than it accepts
- **THEN** the report holds an error entry naming that trustee and the refusal, and the decryption is not aborted
