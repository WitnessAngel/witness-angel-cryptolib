from ._flightbox import FlightBox, FlightboxUtilitiesBase, KEY_CIPHERTEXT_FORMAT_JSON, _copy_data_tree
from .text_validation import (
    count_data_tree_nodes,
    find_ill_formed_text,
    get_ill_formed_text_message,
    is_well_formed_utf8,
)
from .input_validation import (
    MAX_CRYPTOCONF_NODE_COUNT,
    MAX_METADATA_NODE_COUNT,
    InvalidInputError,
    KeyConstraintError,
    MissingPublicKeyError,
    RandomnessError,
    UnsupportedFeatureError,
    validate_flightbox_inputs,
)

import os
import binascii
import hashlib
import logging
from extjson import dump_to_json_bytes
from . import pycryptodome_secret_sharing as _pycryptodome_secret_sharing
from .pycryptodome_secret_sharing import Shamir as _Shamir
from data_utils import MAX_SHARED_SECRET_SHARD_COUNT, do_split_secret_into_shards, split_as_chunks
from .fallback_adapter import encrypt_via_rsa_oaep, encrypt_via_aes_cbc

import time
import struct
from uuid import UUID



AES_BLOCK_SIZE = 16
CHACHA20_POLY1305_NONCE_SIZE = 12
AUTHENTICATOR_TRUSTEE = "authenticator"


def _shamir_128b_split_func(*args, **kwargs):
    return _Shamir.split(*args, **kwargs)


_RANDOM_SAMPLE_SIZE = 64  # Bytes of os.urandom() hashed into each 32-byte block of output
_RANDOM_CONDITIONING_PREFIX = b"WA flightbox random block\x00"
_last_random_sample_digest = None  # For the repetition test, None until the startup test


def _draw_random_sample():
    """Draw a raw sample from os.urandom(), refusing it if it repeats the previous one or is all zeros (a stuck or
    unseeded generator), like the continuous test of FIPS 140-2."""
    global _last_random_sample_digest
    sample = os.urandom(_RANDOM_SAMPLE_SIZE)
    if not isinstance(sample, bytes) or len(sample) != _RANDOM_SAMPLE_SIZE:
        raise RandomnessError("os.urandom() returned %d bytes instead of %d" % (len(sample), _RANDOM_SAMPLE_SIZE))
    sample_digest = hashlib.sha256(sample).digest()
    if sample == bytes(_RANDOM_SAMPLE_SIZE) or sample_digest == _last_random_sample_digest:
        raise RandomnessError("The random generator of the board returned repeated or all-zero bytes")
    _last_random_sample_digest = sample_digest
    return sample


def _get_random_bytes(nbytes):
    """Every random draw of the port (symkeys, nonces and IVs, UUID random bits, Shamir coefficients, HPKE ephemeral
    keys, RSA-OAEP seeds) goes through this function, which conditions os.urandom(): each 32-byte block of output is
    the SHA-256 of a fresh 64-byte sample, so that a generator giving at least 5 bits of min-entropy per byte still
    yields full-entropy blocks. The first call runs a startup test (a first sample, only compared with the next),
    and each sample is compared with the previous one (see the requirements of section 3.1 of the encryptor
    specification on the generator of each board)."""
    if _last_random_sample_digest is None:
        _draw_random_sample()  # Startup test: the next sample must differ from this one
    blocks = []
    remaining = nbytes
    while remaining > 0:
        blocks.append(hashlib.sha256(_RANDOM_CONDITIONING_PREFIX + _draw_random_sample()).digest())
        remaining -= 32
    return b"".join(blocks)[:nbytes]


# The verbatim copy of pycryptodome's Shamir draws its coefficients from its "rng" global
_pycryptodome_secret_sharing.rng = _get_random_bytes


_EPOCH_2000_UNIX_TIME = 946684800  # Seconds from 1970-01-01 to 2000-01-01 (UTC)


def _get_unix_time_in_ten_thousandths_of_second() -> int:
    """Current UNIX time, in 1/10000 s, on any MicroPython port: most bare-metal ports return integer seconds from
    time.time() but have time.time_ns(), and some count from 2000-01-01 instead of 1970-01-01. 0 without a clock."""
    try:
        if hasattr(time, "time_ns"):
            tsi = time.time_ns() // 100000
        else:
            tsi = int(time.time() * 10000)
        if hasattr(time, "gmtime") and time.gmtime(0)[0] == 2000:
            tsi += _EPOCH_2000_UNIX_TIME * 10000
    except (AttributeError, OSError):  # No usable clock: a zero time prefix is allowed
        return 0
    return tsi


def _generate_uuid0() -> UUID:  # Adapted from "uuid0" MIT package
    """Generate a new UUID, prefixed by the current UNIX time in 1/10000 s, then made of 80 random bits"""
    tsi = _get_unix_time_in_ten_thousandths_of_second()
    # Pack as an 8-byte uint and drop the first 2 bytes:
    t_bytes = struct.pack('>Q', tsi)[2:]
    r_bytes = _get_random_bytes(10)

    return UUID(bytes=t_bytes + r_bytes)



## GRABBED FROM CIPHER.PY OF WACTYPTOLIB ##

RSA_OAEP_CHUNKS_SIZE = 60  # SAFE mmini-chunk for RSA


def _check_symmetric_key_length_bytes(key_length_bytes):
    """Symmetric ciphers usually talk in bytes: 16, 24, 32..."""
    if key_length_bytes < 32:
        raise ValueError("The symmetric key length must be superior or equal to 32 bytes")


def _encrypt_via_aes_cbc(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring using AES (CBC mode, PKCS#7 padding).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with AES cryptographic main key (32 bytes, for AES-256) and iv

    :return: dict with field "ciphertext" as bytestring"""
    key = key_dict["key"]
    iv = key_dict["iv"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext = encrypt_via_aes_cbc(plaintext, key, iv)
    return {"ciphertext": ciphertext}


def _encrypt_via_chacha20_poly1305(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with the ChaCha20-Poly1305 AEAD of RFC 8439 (empty associated data).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with a 32 bytes key and a 12 bytes nonce

    :return: dict with fields "ciphertext" and "tag" as bytestrings"""
    import chacha20_poly1305  # Lazy, to spare RAM on deployments without it
    key = key_dict["key"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext, tag = chacha20_poly1305.ChaCha20Poly1305Cipher(key, key_dict["nonce"]).encrypt_and_digest(plaintext)
    return {"ciphertext": ciphertext, "tag": tag}


def _check_asymmetric_key_length_bits(key_length_bits):
    """Asymmetric ciphers usually talk in bits: 1024, 2048, 3072..."""
    if key_length_bits < 2048:
        raise ValueError("The asymmetric key length must be superior or equal to 2048 bits")


# Like the default maximum of flightbox device profiles: modular exponentiations get slow on microcontrollers
MAX_RSA_KEY_LENGTH_BITS = 4096

# Like flightbox device profiles (e < 2^256, the bound of FIPS 186-5): larger exponents make each RSA chunk cost as
# much as a private key operation, and no genuine key has one
MAX_RSA_PUBLIC_EXPONENT_BITS = 256


def _check_rsa_public_numbers(n, e):
    """Check an RSA public key like wacryptolib does before encrypting with it, else e.g. e=1 would leave OAEP
    "ciphertexts" readable by anyone. Unlike wacryptolib, which accepts any odd 3 <= e < n, this port also refuses
    exponents of more than MAX_RSA_PUBLIC_EXPONENT_BITS bits, like device profiles."""
    if type(n) is not int or type(e) is not int:  # Booleans are no integers here
        raise KeyConstraintError("RSA public key components must be integers")
    if e >= 1 << MAX_RSA_PUBLIC_EXPONENT_BITS:
        raise KeyConstraintError("RSA public exponent must have at most %d bits" % MAX_RSA_PUBLIC_EXPONENT_BITS)
    if not (1 << 2047) <= n < (1 << MAX_RSA_KEY_LENGTH_BITS):
        raise KeyConstraintError("RSA modulus must have between 2048 and %d bits" % MAX_RSA_KEY_LENGTH_BITS)
    a, b = n, e if e > 0 else 0
    while b:  # Greatest common divisor (not provided by the math module of MicroPython)
        a, b = b, a % b
    if not n & 1 or not e & 1 or not 3 <= e < n or a != 1:  # An even exponent has no private key
        raise KeyConstraintError("Invalid RSA public key components")


_X25519_P = 2**255 - 19

# Canonical u-coordinates of the points of low order (0, 1, the two points of order 8, and p - 1), with which the
# shared secret would not depend on the ephemeral private key
_X25519_LOW_ORDER_PUBLIC_KEYS = (
    bytes(32),
    b"\x01" + bytes(31),
    binascii.unhexlify("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    binascii.unhexlify("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    binascii.unhexlify("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
)


def _check_x25519_public_key(public_key):
    """Check a raw X25519 public key like hpke_x25519_seal does, but before any random draw."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise KeyConstraintError("X25519 public key must be 32 bytes long")
    if int.from_bytes(public_key, "little") >= _X25519_P:  # This includes keys having their most significant bit set
        raise KeyConstraintError("Non-canonical X25519 public key")
    if public_key in _X25519_LOW_ORDER_PUBLIC_KEYS:
        raise KeyConstraintError("Invalid X25519 public key (low order point)")


def _perform_chunked_encryption_via_rsa_oaep(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with PKCS#1 RSA OAEP (asymmetric algo).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with PUBLIC RSA key object (RSA.RsaKey)

    :return: a dict with field `ciphertext_chunks`, a list of bytestrings having the byte length of the modulus."""
    key = key_dict["key"]
    _key_length_bits = key.size_in_bits() if hasattr(key, "size_in_bits") else key.bit_size
    _check_asymmetric_key_length_bits(_key_length_bits)

    plaintext_chunks = split_as_chunks(plaintext, chunk_size=RSA_OAEP_CHUNKS_SIZE,
                                       must_pad=False, accept_incomplete_chunk=True)

    ciphertext_chunks = encrypt_via_rsa_oaep(plaintext_chunks, public_key=key, get_random_bytes=_get_random_bytes)
    return dict(ciphertext_chunks=ciphertext_chunks)


def _contains_float(data) -> bool:
    """Return True if a data tree holds a float, as a value at any depth (iteratively, without recursion)."""
    pending_items = [data]
    seen_container_ids = set()  # Cyclic data, which the JSON encoder refuses anyway, must not loop forever here
    while pending_items:
        item = pending_items.pop()
        if isinstance(item, float):
            return True
        if isinstance(item, (dict, list, tuple)):
            if id(item) in seen_container_ids:
                continue
            seen_container_ids.add(id(item))
        if isinstance(item, dict):
            pending_items.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending_items.extend(item)
    return False


class FlightboxUtilitiesImpl(FlightboxUtilitiesBase):
    """
    THIS CLASS IS PRIVATE API

    Contains a set of platform-specific functions to deal with time,
    cryptography, and other primitives required for Flightbox to operate.
    """

    # For payload cipher layers and symmetric key cipher layers alike. CHACHA20_POLY1305 SHOULD be preferred for
    # payloads: without signatures (which this port can't carry), an AES_CBC-only payload chain can be altered
    # without detection, AES_CBC having no integrity tag
    SUPPORTED_SYMMETRIC_CIPHER_ALGOS = ["CHACHA20_POLY1305", "AES_CBC"]

    SUPPORTED_ASYMMETRIC_CIPHER_ALGOS = ["RSA_OAEP", "ECIES_X25519"]

    MAX_SHARED_SECRET_SHARD_COUNT = MAX_SHARED_SECRET_SHARD_COUNT

    def __init__(self, logger: logging.Logger, keystore_data: dict) -> None:
        self.logger = logger
        # Dict of trustee dicts of keychain PEMs, only having public keys
        self._keystore_data = keystore_data
        # Digests of the symmetric keys (with their nonce or IV) already used by encrypt_bytestring()
        self._used_symkey_digests = set()

    def raise_validation_error(self, msg: str) -> None:
        raise InvalidInputError(msg)  # A RuntimeError subclass

    def dump_to_json_bytes(self, data):
        # Last resort for the floats that ValidatingFlightBox would have refused: relaxed Extended JSON passes them to
        # json.dumps(), whose repr() loses digits on MicroPython 1.22, so they would differ from the cleartext metadata
        if _contains_float(data):
            raise UnsupportedFeatureError("Floats are not supported in cryptainer metadata (in a key struct)")
        json_bytes = dump_to_json_bytes(data)
        # Last resort for the strings that ValidatingFlightBox would have refused, e.g. with a bare FlightBox: the
        # key struct holding them is then refused before any output, if only after some random draws
        if not is_well_formed_utf8(json_bytes):
            self.raise_validation_error(get_ill_formed_text_message("cryptainer_metadata", " (in a key struct)"))
        return json_bytes

    def generate_uuid0(self) -> UUID:
        return _generate_uuid0()

    def split_secret_into_shards(self, secret: bytes, *, shard_count: int, threshold_count: int) -> list:
        return do_split_secret_into_shards(secret, shard_count=shard_count, threshold_count=threshold_count,
                                           shamir_128b_split_func=_shamir_128b_split_func)

    def generate_symkey(self, cipher_algo: str):
        # Key first, then IV or nonce, like wacryptolib
        if cipher_algo == "AES_CBC":
            return dict(
                key=_get_random_bytes(32),
                iv=_get_random_bytes(AES_BLOCK_SIZE)
            )
        if cipher_algo == "CHACHA20_POLY1305":
            return dict(
                key=_get_random_bytes(32),
                nonce=_get_random_bytes(CHACHA20_POLY1305_NONCE_SIZE)
            )
        raise UnsupportedFeatureError("Unsupported symmetric cipher algo %r" % (cipher_algo,))

    def get_public_key(self, trustee: dict, key_algo: str, keychain_uid: UUID) -> dict:  # FIXME
        """Return the public key of an authenticator trustee, after checking its sanity.

        Raise UnsupportedFeatureError for another trustee type or an unsupported algo, MissingPublicKeyError if
        the keystore data holds no such key, and KeyConstraintError if that key is invalid."""
        trustee_type = trustee["trustee_type"]
        if trustee_type != AUTHENTICATOR_TRUSTEE:
            raise UnsupportedFeatureError("Unsupported trustee type %r" % (trustee_type,))
        if key_algo not in self.SUPPORTED_ASYMMETRIC_CIPHER_ALGOS:  # No assertion, these can be stripped (-O)
            raise UnsupportedFeatureError("Unsupported asymmetric cipher algo %r" % (key_algo,))

        _keystore_uid = trustee["keystore_uid"]  # ID of authenticator is identical to that of its keystore
        self.logger.debug("Fetching asymmetric public key %s/%s to encrypt symmetric key struct", key_algo, keychain_uid)
        try:
            public_key_parameters = self._keystore_data[_keystore_uid][keychain_uid]
            if key_algo == "ECIES_X25519":
                public_key = public_key_parameters["x25519"]  # Raw 32-bytes public key
            else:
                n, e = public_key_parameters["n"], public_key_parameters["e"]
        except KeyError:
            raise MissingPublicKeyError(
                "No %s public key for keychain %s in keystore %s" % (key_algo, keychain_uid, _keystore_uid)
            )

        if key_algo == "ECIES_X25519":
            _check_x25519_public_key(public_key)
            return public_key

        _check_rsa_public_numbers(n, e)
        import pkcs1
        return pkcs1.keys.RsaPublicKey(n, e)

    def _check_symkey_not_reused(self, cipher_algo: str, key_dict: dict):
        nonce_or_iv = key_dict.get("nonce", key_dict.get("iv"))
        if not isinstance(key_dict.get("key"), bytes) or not isinstance(nonce_or_iv, bytes):
            raise InvalidInputError("Symmetric key dict of %s must have bytes key and nonce or IV" % (cipher_algo,))
        digest = hashlib.sha256(cipher_algo.encode() + b"\x00" + key_dict["key"] + b"\x00" + nonce_or_iv).digest()
        if digest in self._used_symkey_digests:
            raise InvalidInputError(
                "A %s symmetric key and its nonce or IV must encrypt only once: encrypt payloads with "
                "payload_encryption.PayloadEncryptor, never chunk by chunk with encrypt_bytestring()" % (cipher_algo,)
            )
        self._used_symkey_digests.add(digest)

    def encrypt_bytestring(self, plaintext: bytes, *, cipher_algo: str, key_dict: dict) -> dict:
        """One-shot encryption, reserved to key wrapping by the flightbox core (step 1): each symmetric key and its
        nonce or IV are refused if they were already used by this utilities object, since encrypting a payload chunk
        by chunk with this method would restart the ChaCha20 keystream with the same nonce. Payloads (step 2) MUST be
        encrypted with payload_encryption.PayloadEncryptor, one cipher context per payload cipher layer."""
        if cipher_algo in self.SUPPORTED_SYMMETRIC_CIPHER_ALGOS:
            self._check_symkey_not_reused(cipher_algo, key_dict)
        if cipher_algo == "RSA_OAEP":
            return _perform_chunked_encryption_via_rsa_oaep(plaintext=plaintext, key_dict=key_dict)
        elif cipher_algo == "ECIES_X25519":
            import hpke_x25519_seal  # Lazy, to spare RAM on RSA-only deployments
            kem_ciphertext, ciphertext = hpke_x25519_seal.seal(
                key_dict["key"], plaintext, ephemeral_private_key=_get_random_bytes(32)
            )
            return dict(kem_ciphertext=kem_ciphertext, ciphertext=ciphertext)
        elif cipher_algo == "CHACHA20_POLY1305":
            return _encrypt_via_chacha20_poly1305(plaintext=plaintext, key_dict=key_dict)
        elif cipher_algo == "AES_CBC":
            return _encrypt_via_aes_cbc(plaintext=plaintext, key_dict=key_dict)
        else:
            raise UnsupportedFeatureError("Unsupported cipher algo %r" % (cipher_algo,))


class ValidatingFlightBox(FlightBox):
    """
    Flightbox core which first checks, before any random draw, that its inputs have at most MAX_CRYPTOCONF_NODE_COUNT
    and MAX_METADATA_NODE_COUNT nodes once expanded (a shared container counted each time it appears, since the
    walks, the copies and the cryptainer expand it), then that every text string of its inputs is a sequence of
    Unicode scalar values (see text_validation.py): the keys and values of the cryptainer metadata, and of the
    cryptoconf (algo names, trustee fields like keystore_owner...), at any depth, since all of them are copied into
    the cryptainer. Else MicroPython would write ill-formed UTF-8, which wacryptolib can't load.

    It then validates all its inputs (see input_validation.py), so that an invalid, unsupported or unresolvable
    input is rejected with a dedicated FlightboxError subclass before any random draw, instead of failing half-way
    or yielding a cryptainer that wacryptolib rejects.

    It must be given a FlightboxUtilitiesImpl, and be preferred to a bare FlightBox.
    """

    def generate_cryptainer_base_and_secrets(
        self, cryptoconf: dict, cryptainer_metadata=None, key_ciphertext_format=KEY_CIPHERTEXT_FORMAT_JSON
    ) -> tuple:
        # First of all, so that the walks below, whose time grows with the expanded size, end quickly
        for label, tree, max_count in (
            ("Cryptoconf", cryptoconf, MAX_CRYPTOCONF_NODE_COUNT),
            ("Cryptainer metadata", cryptainer_metadata, MAX_METADATA_NODE_COUNT),
        ):
            if count_data_tree_nodes(tree, max_count) > max_count:
                self._fbu.raise_validation_error(
                    "%s has more than %d nodes (dicts, lists and values, a shared one counted each time it appears)"
                    % (label, max_count)
                )
        for label, tree in (("cryptoconf", cryptoconf), ("cryptainer_metadata", cryptainer_metadata)):
            location = find_ill_formed_text(tree)
            if location is not None:
                self._fbu.raise_validation_error(get_ill_formed_text_message(label, location))
        validate_flightbox_inputs(self._fbu, cryptoconf, cryptainer_metadata, key_ciphertext_format)
        cryptainer_metadata = _copy_data_tree(cryptainer_metadata)  # The cryptainer must not alias caller data
        return FlightBox.generate_cryptainer_base_and_secrets(
            self, cryptoconf, cryptainer_metadata=cryptainer_metadata, key_ciphertext_format=key_ciphertext_format
        )
