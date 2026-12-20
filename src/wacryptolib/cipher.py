# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

import logging
import math
from typing import BinaryIO, Optional

from schema import Schema, Or, Forbidden

from wacryptolib import _crypto_backend
from wacryptolib.exceptions import EncryptionError, DecryptionError, DecryptionIntegrityError, OperationNotSupported, \
    SchemaValidationError
from wacryptolib.keygen import (
    _check_symmetric_key_length_bytes,
    SUPPORTED_SYMMETRIC_KEY_ALGOS,
    _check_asymmetric_key_length_bits,
    SUPPORTED_ASYMMETRIC_KEY_ALGOS,
)
from wacryptolib.utilities import split_as_chunks, pad_bytes_pkcs7, validate_data_against_schema

logger = logging.getLogger(__name__)

RSA_OAEP_CHUNKS_SIZE = 60


def _get_cipher_algo_conf(cipher_algo):
    if cipher_algo not in CIPHER_ALGOS_REGISTRY:
        raise ValueError("Unknown cipher type '%s'" % cipher_algo)

    cipher_algo_conf = CIPHER_ALGOS_REGISTRY[cipher_algo]
    return cipher_algo_conf


def _gather_bytes_as_blocks(first_data: bytes, second_data: bytes, block_size: int):
    """PRIVATE API

    Split the sum of two bytestrings between a non-empty data payload with a size multiple of block_size,
    and a remainder.

    :return: memory view of formatted data, and bytestring of remainder
    """
    assert block_size > 0, block_size
    full_data = first_data + second_data
    formatted_length = (len(full_data) // block_size) * block_size
    formatted_data = memoryview(full_data[0:formatted_length])
    remainder = full_data[formatted_length:]
    return formatted_data, remainder


def encrypt_bytestring(plaintext: bytes, *, cipher_algo: str, key_dict: dict) -> dict:
    """Encrypt a bytestring with the selected algorithm for the given payload,
    using the provided key dict (which must contain keys/initializers of proper types and lengths).

    :return: dictionary with encryption data"""
    assert isinstance(plaintext, bytes), type(plaintext)
    cipher_algo = cipher_algo.upper()
    logger.debug("Encrypting %d bytes of plaintext with cipher algo %s", len(plaintext), cipher_algo)
    cipher_algo_conf = _get_cipher_algo_conf(cipher_algo=cipher_algo)
    encryption_function = cipher_algo_conf["encryption_function"]
    try:
        cipherdict = encryption_function(key_dict=key_dict, plaintext=plaintext)
    except ValueError as exc:
        raise EncryptionError("Failed %s encryption (%s)" % (cipher_algo, exc)) from exc
    return cipherdict


def decrypt_bytestring(
    cipherdict: dict, *, cipher_algo: str, key_dict: dict, verify_integrity_tags: bool = True
) -> bytes:
    """Decrypt a bytestring with the selected algorithm for the given encrypted data dict,
    using the provided key (which must be of a compatible type and length).

    :param cipherdict: dict with field "ciphertext" as bytestring and (depending
        on the cipher_algo) some other fields like "tag" or "nonce"
        as bytestrings
    :param cipher_algo: one of the supported encryption algorithms
    :param key_dict: dict with secret key fields
    :param verify_integrity_tags: whether to check MAC tags of the ciphertext

    :return: dictionary with encryption data."""
    cipher_algo = cipher_algo.upper()
    logger.debug(
        "Decrypting cipherdict with cipher algo %s, and verify_integrity_tags=%s", cipher_algo, verify_integrity_tags
    )
    cipher_algo_conf = _get_cipher_algo_conf(cipher_algo)
    try:
        check_cipherdict_sanity(cipherdict, cipher_algo=cipher_algo)
    except SchemaValidationError as exc:  # E.g. a corrupted or forged cipherdict
        raise DecryptionError("Malformed %s cipherdict (%s)" % (cipher_algo, exc)) from exc
    decryption_function = cipher_algo_conf["decryption_function"]
    try:
        plaintext = decryption_function(
            key_dict=key_dict, cipherdict=cipherdict, verify_integrity_tags=verify_integrity_tags
        )
    except ValueError as exc:
        # HPKE's "wrong MAC tag" is NOT matched: on a first unseal, it can't be told apart from a wrong key
        if "MAC check failed" in str(exc):  # Hackish check for pycryptodome
            raise DecryptionIntegrityError("Failed %s decryption authentication (%s)" % (cipher_algo, exc)) from exc
        raise DecryptionError("Failed %s decryption (%s)" % (cipher_algo, exc)) from exc
    return plaintext


def _decrypt_unfinished_payload_ciphertext(ciphertext: bytes, *, cipher_algo: str, key_dict: dict) -> tuple:
    """Decrypt, on a best-effort basis, the payload ciphertext of an unfinished cryptainer (an interrupted recording),
    which has no integrity tag and whose end may be missing.

    Stream and AEAD ciphers decrypt the whole ciphertext, without integrity check. AES_CBC decrypts the whole 16-byte
    blocks, without removing any padding, since the encryption was interrupted before padding (if the ciphertext is
    in fact complete, its padding thus stays at the end of the plaintext).

    :return: tuple (plaintext, count of trailing ciphertext bytes discarded)
    :raises DecryptionError: if decryption fails (e.g. a malformed key)"""
    cipher_algo = cipher_algo.upper()
    try:
        _get_cipher_algo_conf(cipher_algo)  # Checks that the algo exists
        key = key_dict.get("key")
        if not isinstance(key, bytes):
            raise ValueError("Missing or non-bytes key")
        _check_symmetric_key_length_bytes(len(key))
        if cipher_algo == "AES_CBC":
            block_size = _crypto_backend.AES_BLOCK_SIZE
            usable_length = len(ciphertext) // block_size * block_size
            discarded_count = len(ciphertext) - usable_length
            plaintext = b""
            if usable_length:
                cipher = _crypto_backend.build_aes_cbc_encrypter(key=key, iv=key_dict["iv"])
                plaintext = bytes(cipher.decrypt(ciphertext[:usable_length]))
            return plaintext, discarded_count
        elif cipher_algo == "AES_EAX":
            decryption_function = _crypto_backend.decrypt_via_aes_eax
        elif cipher_algo == "CHACHA20_POLY1305":
            decryption_function = _crypto_backend.decrypt_via_chacha20_poly1305
        else:
            raise ValueError("Not a payload cipher algorithm")
        plaintext = decryption_function(
            ciphertext, tag=None, key=key, nonce=key_dict["nonce"], verify_integrity_tags=False
        )
        return bytes(plaintext), 0
    except (ValueError, TypeError, KeyError) as exc:
        raise DecryptionError("Failed %s decryption of unfinished ciphertext (%s)" % (cipher_algo, exc)) from exc


def check_cipherdict_sanity(cipherdict: dict, *, cipher_algo: str):
    """Validate the fields of a cipherdict, as produced by encrypt_bytestring() for the selected algorithm.

    Unknown fields are tolerated, since they are not used for decryption.

    :raises SchemaValidationError: if the cipherdict is malformed"""
    cipher_algo = cipher_algo.upper()
    cipher_algo_conf = _get_cipher_algo_conf(cipher_algo)
    validate_data_against_schema(cipherdict, schema=cipher_algo_conf["cipherdict_schema"])


def _encrypt_via_aes_cbc(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring using AES (CBC mode).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with AES cryptographic main key and iv.
        Main key must be 16, 24 or 32 bytes long
        (respectively for *AES-128*, *AES-192* or *AES-256*).

    :return: dict with field "ciphertext" as bytestring"""
    key = key_dict["key"]
    iv = key_dict["iv"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext = _crypto_backend.encrypt_via_aes_cbc(plaintext, key=key, iv=iv)
    cipherdict = {"ciphertext": ciphertext}
    return cipherdict


def _decrypt_via_aes_cbc(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring using AES (CBC mode).

    :param cipherdict: dict with field "ciphertext" as bytestring
    :param key_dict: dict with AES cryptographic main key and nonce.
    :param verify_integrity_tags: whether to check MAC tags of the ciphertext
        (not applicable for this cipher)

    :return: the decrypted bytestring"""
    del verify_integrity_tags  # No use here
    key = key_dict["key"]
    iv = key_dict["iv"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext = cipherdict["ciphertext"]
    plaintext = _crypto_backend.decrypt_via_aes_cbc(ciphertext, key=key, iv=iv)
    return plaintext


def _encrypt_via_aes_eax(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring using AES (EAX mode).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with AES cryptographic main key and nonce.
        Main key must be 16, 24 or 32 bytes long
        (respectively for *AES-128*, *AES-192* or *AES-256*).

    :return: dict with fields "ciphertext" and "tag" as bytestrings"""
    key = key_dict["key"]
    nonce = key_dict["nonce"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext, tag = _crypto_backend.encrypt_via_aes_eax(plaintext, key=key, nonce=nonce)
    cipherdict = {"ciphertext": ciphertext, "tag": tag}
    return cipherdict


def _decrypt_via_aes_eax(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring using AES (EAX mode).

    :param cipherdict: dict with fields "ciphertext", "tag" as bytestrings
    :param key_dict: dict with AES cryptographic main key and nonce.
    :param verify_integrity_tags: whether to check MAC tags of the ciphertext

    :return: the decrypted bytestring"""
    key = key_dict["key"]
    nonce = key_dict["nonce"]
    _check_symmetric_key_length_bytes(len(key))
    plaintext = _crypto_backend.decrypt_via_aes_eax(
        cipherdict["ciphertext"],
        tag=cipherdict["tag"],
        key=key,
        nonce=nonce,
        verify_integrity_tags=verify_integrity_tags,
    )
    return plaintext


def _encrypt_via_chacha20_poly1305(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with the stream cipher ChaCha20.

    Additional cleartext data can be provided so that the
    generated mac tag also verifies its integrity.

    :param plaintext: the bytes to cipher
    :param key_dict: 32 bytes long cryptographic key and nonce

    :return: dict with fields "ciphertext", "tag", and "header" as bytestrings"""
    key = key_dict["key"]
    nonce = key_dict["nonce"]
    _check_symmetric_key_length_bytes(len(key))
    ciphertext, tag = _crypto_backend.encrypt_via_chacha20_poly1305(plaintext, key=key, nonce=nonce)
    encryption = {"ciphertext": ciphertext, "tag": tag}
    return encryption


def _decrypt_via_chacha20_poly1305(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring with the stream cipher ChaCha20.

    :param cipherdict: dict with fields "ciphertext", "tag" and "nonce" as bytestrings
    :param key_dict: 32 bytes long cryptographic key and nonce
    :param verify_integrity_tags: whether to check MAC tags of the ciphertext

    :return: the decrypted bytestring"""
    key = key_dict["key"]
    nonce = key_dict["nonce"]
    _check_symmetric_key_length_bytes(len(key))
    plaintext = _crypto_backend.decrypt_via_chacha20_poly1305(
        cipherdict["ciphertext"],
        tag=cipherdict["tag"],
        key=key,
        nonce=nonce,
        verify_integrity_tags=verify_integrity_tags,
    )

    return plaintext


def _check_rsa_encryption_key(key):
    """Check the size and the public numbers of an RSA key before encrypting with it, the same way for all crypto
    backends, whose key imports differ (e.g. pycryptodome imports public keys with an even exponent, although
    what they encrypt can never be decrypted)."""
    _key_length_bits = key.size_in_bits() if hasattr(key, "size_in_bits") else key.bit_size
    _check_asymmetric_key_length_bits(_key_length_bits)
    n, e = int(key.n), int(key.e)
    if not n & 1:
        raise ValueError("The RSA modulus must be odd")
    if not (3 <= e < n and e & 1):
        raise ValueError("The RSA public exponent must be odd, at least 3 and smaller than the modulus")
    if math.gcd(n, e) != 1:
        raise ValueError("The RSA public exponent and modulus must be coprime")


def check_asymmetric_encryption_key_sanity(key, *, cipher_algo: str) -> None:
    """Check that a key object satisfies the constraints of an asymmetric cipher algo, like encrypt_bytestring()
    does, but without encrypting anything: this allows to reject a key as soon as it is resolved.

    :raises EncryptionError: if the key must not be used for encryption"""
    key_checkers = dict(
        RSA_OAEP=_check_rsa_encryption_key, ECIES_X25519=_check_x25519_key, ML_KEM_768=_check_ml_kem_key
    )
    cipher_algo = cipher_algo.upper()
    if cipher_algo not in key_checkers:
        raise ValueError("Unknown asymmetric cipher type '%s'" % cipher_algo)
    try:
        key_checkers[cipher_algo](key)
    except ValueError as exc:
        raise EncryptionError("Invalid %s encryption key (%s)" % (cipher_algo, exc)) from exc


def _encrypt_via_rsa_oaep(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with PKCS#1 RSA OAEP (asymmetric algo).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with PUBLIC RSA key object (RSA.RsaKey)

    :return: a dict with field `digest_list`, containing bytestring chunks of variable width."""
    key = key_dict["key"]
    _check_rsa_encryption_key(key)

    plaintext_chunks = split_as_chunks(plaintext, chunk_size=RSA_OAEP_CHUNKS_SIZE,
                                       must_pad=False, accept_incomplete_chunk=True)

    ciphertext_chunks = _crypto_backend.encrypt_via_rsa_oaep(plaintext_chunks, public_key=key)
    return dict(ciphertext_chunks=ciphertext_chunks)


def _decrypt_via_rsa_oaep(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring with PKCS#1 RSA OAEP (asymmetric algo).

    :param cipherdict: list of ciphertext chunks
    :param key_dict: dict with PRIVATE RSA key object (RSA.RsaKey)
    :param verify_integrity_tags: whether to check MAC tags of the ciphertext
        (not applicable for this cipher, OAEP is always checked)

    :return: the decrypted bytestring"""
    key = key_dict["key"]
    _key_length_bits = key.size_in_bits() if hasattr(key, "size_in_bits") else key.bit_size
    _check_asymmetric_key_length_bits(_key_length_bits)

    # Retrocompatibility for previous (incorrect) "digest_list" naming
    field_name = "digest_list" if "digest_list" in cipherdict else "ciphertext_chunks"
    ciphertext_chunks = cipherdict[field_name]

    plaintext_chunks = _crypto_backend.decrypt_via_rsa_oaep(
        ciphertext_chunks, private_key=key)
    return b"".join(plaintext_chunks)


# ECIES_X25519 is HPKE (RFC 9180) Base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305,
# empty info and AAD. ChaCha20-Poly1305 rather than AES-256-GCM, because: the pure python fallback (micropython)
# already has it while GCM would need a new GHASH implementation; add-rotate-xor is less prone to timing leaks than
# table-based pure python AES; RFC 9180 Appendix A.2 has a test vector for exactly this suite (none for X25519 +
# AES-256-GCM); security margins are equal and hardware AES speed is irrelevant for tiny key structs.
# All these parameters are fixed by the algorithm name: changing any of them requires a new name.
# Same value as in the pure python sealing (= Crypto.Protocol.HPKE.AEAD.CHACHA20_POLY1305)
ECIES_X25519_HPKE_AEAD_ID = 0x0003  # HPKE AEAD id of ChaCha20-Poly1305 (RFC 9180)


def _check_x25519_key(key):
    if not isinstance(key, _crypto_backend.ecc_key_class_fetcher()):
        raise ValueError("ECIES_X25519 requires an X25519 key, not %r" % type(key))
    if key.curve != "Curve25519":
        raise ValueError("ECIES_X25519 requires an X25519 key, not a %s one" % key.curve)


def _encrypt_via_ecies_x25519(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with ECIES over X25519 (asymmetric algo, see ECIES_X25519_HPKE_AEAD_ID).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with PUBLIC X25519 key object (ECC.EccKey)

    :return: a dict with fields `kem_ciphertext` (ephemeral public key) and `ciphertext` (with its MAC tag)."""
    key = key_dict["key"]
    _check_x25519_key(key)
    kem_ciphertext, ciphertext = _crypto_backend.encrypt_via_hpke(
        plaintext, public_key=key, aead_id=ECIES_X25519_HPKE_AEAD_ID)
    return dict(kem_ciphertext=kem_ciphertext, ciphertext=ciphertext)


def _decrypt_via_ecies_x25519(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring with ECIES over X25519 (asymmetric algo).

    :param cipherdict: dict with fields `kem_ciphertext` and `ciphertext` as bytestrings
    :param key_dict: dict with PRIVATE X25519 key object (ECC.EccKey)
    :param verify_integrity_tags: ignored, the MAC tag is always checked (like RSA_OAEP, as no key layer skips it)

    :return: the decrypted bytestring"""
    key = key_dict["key"]
    _check_x25519_key(key)
    return _crypto_backend.decrypt_via_hpke(
        cipherdict["kem_ciphertext"], cipherdict["ciphertext"], private_key=key, aead_id=ECIES_X25519_HPKE_AEAD_ID)


def _create_hashers_dict(hash_algos):
    hashers_dict = {}

    for hash_algo in hash_algos:
        hasher_instance = _crypto_backend.get_hasher_instance(hash_algo)
        hashers_dict[hash_algo] = hasher_instance

    return hashers_dict


def _update_hashers_dict(hashers_dict, chunk):
    for hash_algo, hasher_instance in hashers_dict.items():
        hasher_instance.update(chunk)


def _get_hashers_dict_digests(hashers_dict):
    digests = {}
    for hash_algo, hasher_instance in hashers_dict.items():
        digest = hasher_instance.digest()
        assert 32 <= len(digest) <= 64, len(digest)
        digests[hash_algo] = digest
    return digests


class EncryptionNodeBase:
    """General class of Encrytion Stream Node"""

    _is_finished = False

    BLOCK_SIZE = 1
    _remainder = b""  # Used when BLOCK_SIZE != 1

    _cipher = None  # Created by subclasses
    _hashers_dict = None

    def __init__(self, ciphertext_hash_algos=()):
        """Base class for nodes able to encrypt and digest data chunk by chunk.

        :param ciphertext_hash_algos: different hash algorithms to apply on ciphertext
        """
        self._hashers_dict = _create_hashers_dict(ciphertext_hash_algos)

    def _encrypt_aligned_payload(self, plaintext, finalize=False):
        if not plaintext:
            return b""  # Shortcut
        ciphertext = self._cipher.encrypt(plaintext)
        assert isinstance(ciphertext, bytes), type(ciphertext)

        if finalize and hasattr(self._cipher, "finalize"):
            assert self._is_finished
            # Cipher with builtin (redundant) padding, alas...
            ciphertext += self._cipher.finalize()

        _update_hashers_dict(self._hashers_dict, chunk=ciphertext)
        return ciphertext

    def encrypt(self, plaintext) -> bytes:
        """Encrypt a bytestring and Hash a result (ciphertext) with the selected hash algorithm.

        return : a ciphertext
        """
        if self._is_finished:  # Not an assert (python -O)
            raise EncryptionError("Encryption node is already finalized, it can't encrypt more data")
        if self.BLOCK_SIZE != 1:
            formatted_plaintext, self._remainder = _gather_bytes_as_blocks(
                self._remainder, plaintext, block_size=self.BLOCK_SIZE
            )
            plaintext = formatted_plaintext
        ciphertext = self._encrypt_aligned_payload(plaintext)
        return ciphertext

    def finalize(self) -> bytes:
        """Finalize by the encryption the remainder?????????

        : block_size : The output length is guaranteed to be a multiple of block_size

        : return : a ciphertext
        """
        if self._is_finished:  # Not an assert (python -O)
            raise EncryptionError("Encryption node is already finalized")
        self._is_finished = True

        ciphertext = b""

        if self.BLOCK_SIZE != 1:
            padded_remainder = pad_bytes_pkcs7(self._remainder, block_size=self.BLOCK_SIZE)
            ciphertext = self._encrypt_aligned_payload(padded_remainder, finalize=True)

            self._remainder = b""

        return ciphertext

    def get_ciphertext_integrity_tags(self) -> dict:
        if not self._is_finished:  # Not an assert (python -O)
            raise EncryptionError("Encryption node must be finalized before its integrity tags are read")
        return dict(payload_macs=self._get_payload_macs(), payload_digests=self._get_payload_digests())

    def _get_payload_digests(self) -> dict:
        return _get_hashers_dict_digests(self._hashers_dict)

    def _get_payload_macs(self) -> dict:
        return {}


class AesCbcEncryptionNode(EncryptionNodeBase):
    """Encrypt a bytestring using AES (CBC mode)."""

    BLOCK_SIZE = _crypto_backend.AES_BLOCK_SIZE

    def __init__(self, key_dict: dict, ciphertext_hash_algos=()):
        super().__init__(ciphertext_hash_algos=ciphertext_hash_algos)
        self._key = key_dict["key"]
        self._iv = key_dict["iv"]
        self._cipher = _crypto_backend.build_aes_cbc_encrypter(self._key, iv=self._iv)


class AesEaxEncryptionNode(EncryptionNodeBase):
    """Encrypt a bytestring using AES (EAX mode)."""

    def __init__(self, key_dict: dict, ciphertext_hash_algos=()):
        super().__init__(ciphertext_hash_algos=ciphertext_hash_algos)
        self._key = key_dict["key"]
        self._nonce = key_dict["nonce"]
        self._cipher = _crypto_backend.build_aes_eax_cipher(self._key, nonce=self._nonce)

    def _get_payload_macs(self) -> dict:
        return {"tag": self._cipher.digest()}


class Chacha20Poly1305EncryptionNode(EncryptionNodeBase):
    """Encrypt a bytestring using ChaCha20 with Poly1305 authentication."""

    def __init__(self, key_dict: dict, ciphertext_hash_algos=()):
        super().__init__(ciphertext_hash_algos=ciphertext_hash_algos)

        self._key = key_dict["key"]
        self._nonce = key_dict["nonce"]
        self._cipher = _crypto_backend.build_chacha20_poly1305_cipher(self._key, nonce=self._nonce)

    def _get_payload_macs(self) -> dict:
        return {"tag": self._cipher.digest()}


class PayloadEncryptionPipeline:
    """PRIVATE API FOR NOW

    Pipeline to encrypt data through several encryption nodes, and stream it to an output
    binary stream (e.g. file or ByteIO)

    The output stream may be None at creation, and be provided with `set_output_stream()` before the first chunk,
    so that an output file only gets created once the whole pipeline is successfully built.

    Chunks are refused after finalization, and finalization happens once. Any exception raised while encrypting
    a chunk or finalizing (e.g. a write error of the output stream) puts the pipeline in a failed state, where
    every further call raises an EncryptionError: the output is then partial, so no integrity tags can be
    obtained for it.
    """

    _finalized = False
    _failed = False

    def __init__(self, output_stream: Optional[BinaryIO], secrets: dict):
        self._output_stream = output_stream
        self._cipher_streams = []

        _payload_plaintext_hash_algos = secrets["payload_plaintext_hash_algos"]
        self._plaintext_hashers_dict = _create_hashers_dict(_payload_plaintext_hash_algos)

        payload_cipher_layer_extracts = secrets["payload_cipher_layer_extracts"]

        for payload_cipher_layer_extract in payload_cipher_layer_extracts:
            payload_cipher_algo = payload_cipher_layer_extract["cipher_algo"].upper()
            symkey = payload_cipher_layer_extract["symkey"]
            payload_hash_algos = payload_cipher_layer_extract["hash_algos"]

            cipher_algo_conf = _get_cipher_algo_conf(cipher_algo=payload_cipher_algo)
            encryption_class = cipher_algo_conf["encryption_node_class"]

            if encryption_class is None:
                raise OperationNotSupported("Node class %s is not implemented" % payload_cipher_algo)

            self._cipher_streams.append(encryption_class(key_dict=symkey, ciphertext_hash_algos=payload_hash_algos))

    def set_output_stream(self, output_stream: BinaryIO):
        """Provide the output stream of a pipeline created without it."""
        if self._output_stream is not None:
            raise EncryptionError("Payload encryption pipeline already has an output stream")
        self._output_stream = output_stream

    def _ensure_not_failed(self):
        if self._failed:
            raise EncryptionError("Payload encryption pipeline has failed, it can't be used anymore")

    def _ensure_still_open(self):  # Not asserts (python -O)
        self._ensure_not_failed()
        if self._finalized:
            raise EncryptionError("Payload encryption pipeline is already finalized")
        if self._output_stream is None:
            raise EncryptionError("Payload encryption pipeline has no output stream yet")

    def encrypt_chunk(self, chunk):
        self._ensure_still_open()
        try:
            _update_hashers_dict(self._plaintext_hashers_dict, chunk=chunk)

            for cipher in self._cipher_streams:
                ciphertext = cipher.encrypt(chunk)
                chunk = ciphertext
            self._output_stream.write(ciphertext)
        except BaseException:  # Hashers, ciphers and output are now out of sync
            self._failed = True
            raise

    def finalize(self):
        logger.debug("Finalizing payload encryption pipeline with %d encryption nodes", len(self._cipher_streams))
        self._ensure_still_open()
        try:
            current_plaintext = b""
            for cipher in self._cipher_streams:
                ciphertext = b""
                if current_plaintext:
                    ciphertext = cipher.encrypt(current_plaintext)
                ciphertext += cipher.finalize()
                current_plaintext = ciphertext
            self._output_stream.write(ciphertext)
            self._output_stream.flush()
        except BaseException:
            self._failed = True
            raise
        self._finalized = True

    def get_payload_integrity_tags(self) -> list:
        logger.debug(
            "Getting payload integrity tags of payload encryption pipeline with %d encryption nodes",
            len(self._cipher_streams),
        )
        self._ensure_not_failed()
        if not self._finalized:  # Else tags of a partial payload
            raise EncryptionError("Payload encryption pipeline must be finalized before its integrity tags are read")

        plaintext_digests = _get_hashers_dict_digests(self._plaintext_hashers_dict)

        ciphertext_integrity_tags = []
        for cipher in self._cipher_streams:
            ciphertext_integrity_tags.append(cipher.get_ciphertext_integrity_tags())

        return dict(plaintext_digests=plaintext_digests, ciphertext_integrity_tags=ciphertext_integrity_tags)


def _check_ml_kem_key(key):
    _crypto_backend.check_pq_key_algo(key, "ML_KEM_768")  # Also rejects weaker ML-KEM-512 keys


def _encrypt_via_ml_kem_768(plaintext: bytes, key_dict: dict) -> dict:
    """Encrypt a bytestring with ML-KEM-768 (post-quantum asymmetric algo), as a KEM+DEM
    construction (HPKE Base mode with ChaCha20-Poly1305).

    :param plaintext: the bytes to cipher
    :param key_dict: dict with ML-KEM key object (only its public part is used, like for RSA_OAEP)

    :return: a dict with fields `kem_ciphertext` (key encapsulation) and `ciphertext` (authenticated payload)"""
    key = key_dict["key"]
    _check_ml_kem_key(key)
    if key.has_private():
        key = key.public_key()  # Else HPKE would consider it as the receiver key of a decryption
    kem_ciphertext, ciphertext = _crypto_backend.encrypt_via_ml_kem_768(plaintext, public_key=key)
    return dict(kem_ciphertext=kem_ciphertext, ciphertext=ciphertext)


def _decrypt_via_ml_kem_768(cipherdict: dict, key_dict: dict, verify_integrity_tags: bool = True) -> bytes:
    """Decrypt a bytestring with ML-KEM-768 (post-quantum asymmetric algo).

    :param cipherdict: dict with fields `kem_ciphertext` and `ciphertext`
    :param key_dict: dict with PRIVATE ML-KEM key object
    :param verify_integrity_tags: ignored, the AEAD tag is always verified

    :return: the decrypted bytestring"""
    key = key_dict["key"]
    _check_ml_kem_key(key)
    if not key.has_private():
        raise ValueError("A private ML-KEM key is required for decryption")
    try:
        return _crypto_backend.decrypt_via_ml_kem_768(
            cipherdict["kem_ciphertext"], cipherdict["ciphertext"], private_key=key
        )
    except (ValueError, TypeError, KeyError) as exc:  # Malformed cipherdicts are corrupted ciphertexts too
        # With a KEM + AEAD, a wrong private key and a tampered ciphertext can NOT be told apart: ML-KEM's implicit
        # rejection then yields a random key, and the AEAD tag check fails (so, like for ECIES_X25519, neither is
        # reported as an integrity error)
        raise ValueError("Wrong ML-KEM private key or corrupted ciphertext (%s)" % exc) from exc


# This file is part of Witness Angel Cryptolib
# SPDX-FileCopyrightText: Copyright Prolifik SARL
# SPDX-License-Identifier: GPL-2.0-or-later

def _build_cipherdict_schema(*fields):
    return Schema({field: bytes for field in fields}, ignore_extra_keys=True)


CIPHER_ALGOS_REGISTRY = dict(
    ## SYMMETRIC ENCRYPTION ##
    # ALL encryption/decryption routines must handle a "ciphertext" attribute on their cipherdict
    AES_CBC={
        "encryption_function": _encrypt_via_aes_cbc,
        "decryption_function": _decrypt_via_aes_cbc,
        "cipherdict_schema": _build_cipherdict_schema("ciphertext"),
        "encryption_node_class": AesCbcEncryptionNode,
        "is_authenticated": False,
    },
    AES_EAX={
        "encryption_function": _encrypt_via_aes_eax,
        "decryption_function": _decrypt_via_aes_eax,
        "cipherdict_schema": _build_cipherdict_schema("ciphertext", "tag"),
        "encryption_node_class": AesEaxEncryptionNode,
        "is_authenticated": True,
    },
    CHACHA20_POLY1305={
        "encryption_function": _encrypt_via_chacha20_poly1305,
        "decryption_function": _decrypt_via_chacha20_poly1305,
        "cipherdict_schema": _build_cipherdict_schema("ciphertext", "tag"),
        "encryption_node_class": Chacha20Poly1305EncryptionNode,
        "is_authenticated": True,
    },
    ## ASYMMETRIC ENCRYPTION (proper part of the keypair must be provided) ##
    RSA_OAEP={
        "encryption_function": _encrypt_via_rsa_oaep,
        "decryption_function": _decrypt_via_rsa_oaep,
        "cipherdict_schema": Schema(
            Or(
                # Both namings at once are ambiguous, since decryption would just ignore one of them
                {"ciphertext_chunks": [bytes], Forbidden("digest_list"): object},  # Empty for an empty plaintext
                {"digest_list": [bytes], Forbidden("ciphertext_chunks"): object},  # Legacy naming, in old cryptainers
                ignore_extra_keys=True,
            )
        ),
        "encryption_node_class": None,
        "is_authenticated": False,
    },
    ECIES_X25519={
        "encryption_function": _encrypt_via_ecies_x25519,
        "decryption_function": _decrypt_via_ecies_x25519,
        "cipherdict_schema": _build_cipherdict_schema("kem_ciphertext", "ciphertext"),
        "encryption_node_class": None,
        "is_authenticated": True,
    },
    ML_KEM_768={
        "encryption_function": _encrypt_via_ml_kem_768,
        "decryption_function": _decrypt_via_ml_kem_768,
        "cipherdict_schema": _build_cipherdict_schema("kem_ciphertext", "ciphertext"),
        "encryption_node_class": None,
        "is_authenticated": True,  # The DEM is an AEAD (ChaCha20-Poly1305)
    },
)

#: These values can be used as 'cipher_algo'.
SUPPORTED_CIPHER_ALGOS = sorted(CIPHER_ALGOS_REGISTRY.keys())
assert set(SUPPORTED_SYMMETRIC_KEY_ALGOS) <= set(SUPPORTED_CIPHER_ALGOS)

SUPPORTED_SYMMETRIC_CIPHER_ALGOS = sorted(set(SUPPORTED_SYMMETRIC_KEY_ALGOS) & set(SUPPORTED_CIPHER_ALGOS))
SUPPORTED_ASYMMETRIC_CIPHER_ALGOS = sorted(set(SUPPORTED_ASYMMETRIC_KEY_ALGOS) & set(SUPPORTED_CIPHER_ALGOS))

AUTHENTICATED_CIPHER_ALGOS = sorted(k for (k, v) in CIPHER_ALGOS_REGISTRY.items() if v["is_authenticated"])
assert set(AUTHENTICATED_CIPHER_ALGOS) <= set(SUPPORTED_CIPHER_ALGOS)

STREAMABLE_CIPHER_ALGOS = sorted(k for (k, v) in CIPHER_ALGOS_REGISTRY.items() if v["encryption_node_class"])
assert set(STREAMABLE_CIPHER_ALGOS) < set(SUPPORTED_CIPHER_ALGOS)
